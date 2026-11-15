/** ExSIEM — release regression test. */
/**
 * No screen has to download the database schema before it can draw.
 *
 * WHERE THIS CAME FROM. shared/schema.ts is every table definition the server
 * has, and it brings the database library with it: 427 KB of JavaScript, 95 KB
 * gzipped. Eight client modules imported a VALUE from it — six screens for the
 * insert schema their form validates against (users, roles, tenants, agents, AI
 * models, assets), two for a list of a dozen strings — and a static import
 * means the screen's own code cannot run until all of it has arrived. Nothing
 * on those screens needs a schema until somebody submits a form.
 *
 * WHAT CHANGED. The forms still validate against the same schemas — there is
 * no second copy to drift — but through lib/lazyZodResolver, which imports the
 * schema the first time the form validates. The two lists moved to
 * shared/vocabularies.ts, which has no imports at all; shared/schema.ts
 * re-exports them.
 *
 * WHAT IT HOLDS. Following static value imports (not `import type`, not
 * `import()`) from every module under client/src, through shared/ as well:
 * none reaches shared/schema.ts. And the pieces that make that possible are
 * what they claim to be.
 *
 * Shown to fail: `import { insertTenantSchema } from "@shared/schema"` in
 * pages/tenants.tsx again.
 *
 * Run: npx tsx tests/screens-do-not-load-the-database-schema.test.ts
 */
import fs from "node:fs";
import path from "node:path";

let passed = 0, failed = 0;
const ok = (cond: unknown, msg: string) => {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
};
const ROOT = path.resolve(import.meta.dirname, "..");
const SCHEMA = path.join(ROOT, "shared/schema.ts");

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

/** Specifiers a module imports or re-exports as VALUES, statically. */
function staticValueImports(src: string): string[] {
  const code = src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
  const out: string[] = [];
  for (const m of code.matchAll(/^[ \t]*(import|export)\s+(type\s+)?((?:[^'";]|\n)*?)\sfrom\s+["']([^"']+)["']/gm)) {
    if (m[2]) continue; // import type … / export type …
    const clause = m[3].trim();
    // `{ type A, type B }` — every name is a type, so nothing is imported at run time.
    const braces = /^\{([\s\S]*)\}$/.exec(clause);
    if (braces) {
      const names = braces[1].split(",").map((n) => n.trim()).filter(Boolean);
      if (names.length > 0 && names.every((n) => n.startsWith("type "))) continue;
    }
    out.push(m[4]);
  }
  for (const m of code.matchAll(/^[ \t]*import\s+["']([^"']+)["']/gm)) out.push(m[1]); // side-effect import
  return out;
}

function walk(dir: string, out: string[] = []): string[] {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) walk(p, out);
    else if (/\.(ts|tsx)$/.test(e.name) && !/\.d\.ts$/.test(e.name)) out.push(p);
  }
  return out;
}

console.log("\n── nothing under client/src reaches the schema by a static import ──");
const roots = walk(path.join(ROOT, "client/src"));
const parent = new Map<string, string | null>();
const reached: string[] = [];
const queue: string[] = [];
for (const r of roots) { parent.set(r, null); queue.push(r); }
while (queue.length) {
  const f = queue.pop()!;
  for (const spec of staticValueImports(fs.readFileSync(f, "utf8"))) {
    const r = resolve(spec, f);
    if (!r) continue;
    if (r === SCHEMA) { reached.push(path.relative(ROOT, f)); continue; }
    if (parent.has(r)) continue;
    parent.set(r, f);
    queue.push(r);
  }
}
ok(roots.length > 250, `read ${roots.length} client modules and ${parent.size - roots.length} shared ones they import`);
ok(reached.length === 0, `none imports a value from shared/schema.ts${reached.length ? `  [${reached.slice(0, 5).join(", ")}]` : ""}`);

console.log("\n── how ──");
const read = (p: string) => fs.readFileSync(path.join(ROOT, p), "utf8");
{
  const lazy = read("client/src/lib/lazyZodResolver.ts");
  ok(/ready \?\?= load\(\)\.then\(\(schema\) => zodResolver\(schema\)/.test(lazy), "lazyZodResolver loads the schema on the first validation and keeps it");
  ok(/catch \{\s*ready = null;/.test(lazy) && /toast\(\{ variant: "destructive"/.test(lazy) && /errors: \{ root: \{ type: "load", message \} \}/.test(lazy),
    "a failed download is reported on the form and by a toast, and the next attempt tries again");
}
for (const [page, n] of [["tenants", 1], ["agents", 1], ["roles", 1], ["users", 2], ["ai-models", 2], ["assets", 2]] as const) {
  const src = read(`client/src/pages/${page}.tsx`);
  const uses = (src.match(/resolver: lazyZodResolver(?:<\w+>)?\(/g) ?? []).length;
  ok(uses === n && /import\("@shared\/schema"\)/.test(src) && !/zodResolver\((?:insert|create|update)\w*Schema\)/.test(src),
    `pages/${page}.tsx: ${n === 1 ? "its form validates" : "both forms validate"} against the shared schema, loaded on demand`);
}
{
  const vocab = read("shared/vocabularies.ts");
  const code = vocab.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
  ok(!/^\s*import\s/m.test(code) && /export const AI_TASK_TYPES = \[/.test(code) && /export const NETWORK_ASSET_TYPES = \[/.test(code),
    "shared/vocabularies.ts holds the two lists and imports nothing");
  const schema = read("shared/schema.ts");
  ok(/import \{ AI_TASK_TYPES, type AiTaskType, NETWORK_ASSET_TYPES, NETWORK_ASSET_CRITICALITIES, NETWORK_ASSET_STATUSES \} from "\.\/vocabularies";/.test(schema)
    && /export \{ AI_TASK_TYPES, type AiTaskType \};/.test(schema) && /taskType: text\("task_type", \{ enum: AI_TASK_TYPES \}\)/.test(schema)
    && !/export const AI_TASK_TYPES = \[/.test(schema),
    "shared/schema.ts imports them, constrains its columns with them and re-exports them — one list, not two");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} screens-do-not-load-the-database-schema: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
