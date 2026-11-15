/** ExSIEM — release regression test. */
/**
 * The first load does not carry the charts or animation libraries.
 *
 * WHERE THIS CAME FROM. Every cold load — the login screen included, which
 * draws no chart — downloaded recharts (457 KB, 118 KB gzipped) and
 * framer-motion (111 KB, 36 KB gzipped). Two causes:
 *
 *   - the landing page is in the entry bundle (deliberately: it is needed the
 *     moment auth resolves) and imported LiveEpsWidget STATICALLY. AppShell
 *     already lazy-loaded that same widget for exactly this reason, with a
 *     comment saying so; the page two imports away undid it.
 *   - `clsx`, a 300-byte helper every screen uses, was left for the bundler to
 *     place, and it placed it in the charts chunk (recharts depends on it) — so
 *     the entry imported the charts chunk for that alone.
 *
 * WHAT IT HOLDS. Walking static imports from the client entry (dynamic
 * `import()` and `import type` are not followed — they are not on the critical
 * path), no module reached imports recharts, framer-motion or the graph
 * library, and none reaches shared/schema.ts (the whole database schema,
 * 417 KB). And the shared helpers have a chunk of their own.
 *
 * Shown to fail: make pages/home.tsx import LiveEpsWidget statically again.
 *
 * Run: npx tsx tests/first-load-carries-no-charts.test.ts
 */
import fs from "node:fs";
import path from "node:path";

let passed = 0, failed = 0;
const ok = (cond: unknown, msg: string) => {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
};
const ROOT = path.resolve(import.meta.dirname, "..");
const HEAVY = ["recharts", "framer-motion", "@xyflow/react"];

function resolve(spec: string, from: string): string | null {
  let base: string;
  if (spec.startsWith("@/")) base = path.join(ROOT, "client/src", spec.slice(2));
  else if (spec.startsWith("@shared/")) base = path.join(ROOT, "shared", spec.slice(8));
  else if (spec.startsWith(".")) base = path.resolve(path.dirname(from), spec);
  else return null;
  for (const ext of ["", ".tsx", ".ts", "/index.tsx", "/index.ts"]) {
    const p = base + ext;
    if (fs.existsSync(p) && fs.statSync(p).isFile()) return p;
  }
  return null;
}

/** Static value imports/re-exports of a module: specifiers, minus `import type` and dynamic import(). */
function staticImports(src: string): string[] {
  const code = src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
  const out: string[] = [];
  for (const m of code.matchAll(/^[ \t]*(import|export)\s+(type\s+)?([^'";]*?\sfrom\s+)?["']([^"']+)["']/gm)) {
    if (m[2]) continue;                       // import type … / export type …
    if (m[1] === "export" && !m[3]) continue; // `export "x"` is not a thing; needs `from`
    out.push(m[4]);
  }
  return out;
}

const entry = path.join(ROOT, "client/src/main.tsx");
const parent = new Map<string, string | null>([[entry, null]]);
const heavyHits: string[] = [];
let schemaVia: string | null = null;
const queue = [entry];
while (queue.length) {
  const f = queue.pop()!;
  for (const spec of staticImports(fs.readFileSync(f, "utf8"))) {
    if (HEAVY.includes(spec)) { heavyHits.push(`${spec} ← ${chain(f)}`); continue; }
    const r = resolve(spec, f);
    if (!r || parent.has(r)) continue;
    parent.set(r, f);
    if (r === path.join(ROOT, "shared/schema.ts")) { schemaVia = chain(f); continue; }
    queue.push(r);
  }
}
function chain(f: string): string {
  const parts: string[] = [];
  for (let c: string | null | undefined = f; c; c = parent.get(c)) parts.push(path.relative(path.join(ROOT, "client/src"), c));
  return parts.slice(0, 5).join(" ← ");
}

console.log("\n── the critical path ──");
ok(parent.size > 40 && parent.has(path.join(ROOT, "client/src/pages/home.tsx")) && parent.has(path.join(ROOT, "client/src/components/AppShell.tsx")),
  `walked ${parent.size} modules loaded before anything is shown — the landing page and the app shell among them`);
ok(heavyHits.length === 0, `none of them imports the charts, animation or graph library${heavyHits.length ? `  [${heavyHits.slice(0, 3).join(" | ")}]` : ""}`);
ok(schemaVia === null, `none of them imports the database schema${schemaVia ? `  [via ${schemaVia}]` : ""}`);
ok(!parent.has(path.join(ROOT, "client/src/components/LiveEpsWidget.tsx")), "the live-rate widget (charts + animation) is not on it");

console.log("\n── how ──");
const home = fs.readFileSync(path.join(ROOT, "client/src/pages/home.tsx"), "utf8");
ok(/const LiveEpsWidget = lazy\(\(\) => import\("@\/components\/LiveEpsWidget"\)/.test(home) && /<Suspense fallback=\{<div className="h-24" aria-hidden \/>\}><LiveEpsWidget \/><\/Suspense>/.test(home),
  "the landing page loads the widget lazily, holding its space while it arrives");
const vite = fs.readFileSync(path.join(ROOT, "vite.config.ts"), "utf8");
ok(/"vendor-utils":\s*\["clsx", "tailwind-merge", "class-variance-authority"\]/.test(vite), "the helpers every screen uses have a chunk of their own, so no library chunk is imported for them");

console.log(`\n${failed === 0 ? "✅" : "❌"} first-load-carries-no-charts: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
