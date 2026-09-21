/**
 * A package script that needs the database loads `.env`; the others say so.
 *
 * `npm run rules:pivots` was `tsx tools/rule-pivot-audit.mjs` while every other
 * DB-backed script in the same block was `tsx --env-file-if-exists=.env …`. In
 * a normal installed checkout — one with a `.env`, which is where every one of
 * these scripts is run — it died before printing a line:
 *
 *     Error: DATABASE_URL must be set. Did you forget to provision a database?
 *         at server/db.ts:8
 *         at async tools/rule-pivot-audit.mjs:35
 *
 * `export $(grep -v '^#' .env | xargs)` first and the same audit runs to
 * completion, so nothing was wrong with the tool (audit L-03). One script had
 * simply been added without the flag, and no check held the block together.
 *
 * It is one script and not two: `rules:evidence` has no flag either, and it
 * does not need one. Its entry imports server/outOfBoxRules.ts, which reaches
 * server/db only through an `await import("./db")` inside the seeding
 * function — so the module loads, the audit runs, and the environment is never
 * read. The gate follows that distinction rather than counting imports.
 *
 * THE RULE IS READ OFF THE SOURCE, NOT OFF A LIST. For every package script,
 * this gate finds the file each command actually runs, walks its LOCAL import
 * graph — static imports, `export … from`, `require()`, and the dynamic
 * `await import(join(ROOT, "server/…"))` form the content audits use — and asks
 * whether that graph reaches `server/db.ts`, the module whose top-level code
 * throws when DATABASE_URL is unset. If it does, the command must load the env
 * file (`--env-file-if-exists=.env`, or `--env-file=`). A script that touches
 * no database is left alone: `rules:evidence` reads the rule sources off disk
 * and exits 0 with the environment empty, and the gate says so rather than
 * demanding a flag it does not need.
 *
 * So the gate keeps holding after the next edit: add a `server/db` import to a
 * tool and its script has to grow the flag; drop the import and the obligation
 * goes away on its own.
 *
 * Red-proof: take `--env-file-if-exists=.env` off any DB-backed script
 * (1 fail naming it and the import chain).
 *
 * Run: npx tsx tests/package-script-env-file.test.ts
 */
import { existsSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0; const fails: string[] = [];
const ok = (c: any, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; fails.push(m); console.log(`  ✗ FAIL: ${m}`); } };

const pkg = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8"));
const scripts: Record<string, string> = pkg.scripts ?? {};

// ── resolving a module specifier to a file in this repository ───────────────
const EXTS = ["", ".ts", ".tsx", ".mts", ".mjs", ".cjs", ".js", ".jsx"];
const ALIASES: [RegExp, string][] = [[/^@shared\//, "shared/"], [/^@\//, "client/src/"]];
function resolveLocal(spec: string, fromFile: string): string | null {
  let base: string;
  if (spec.startsWith(".")) base = resolve(dirname(fromFile), spec);
  else {
    const alias = ALIASES.find(([re]) => re.test(spec));
    if (alias) base = join(ROOT, spec.replace(alias[0], alias[1]));
    else if (spec.startsWith("/") && spec.startsWith(ROOT)) base = spec;
    else return null;                       // a bare package: not our source
  }
  // `import "./x.js"` in TypeScript source means ./x.ts on disk.
  const candidates = [base, ...EXTS.map((e) => base + e), ...EXTS.map((e) => join(base, "index" + e))];
  if (/\.js$/.test(base)) candidates.unshift(base.replace(/\.js$/, ".ts"));
  for (const c of candidates) { try { if (existsSync(c) && statSync(c).isFile()) return c; } catch { /* unreadable */ } }
  return null;
}

// Static forms. These are hoisted, so they run at module load wherever they sit.
const STATIC_RES: RegExp[] = [
  /\bimport\s+[^;]*?\bfrom\s*["'`]([^"'`]+)["'`]/g,     // import x from "y"
  /\bexport\s+[^;]*?\bfrom\s*["'`]([^"'`]+)["'`]/g,     // export { x } from "y"
  /\bimport\s*["'`]([^"'`]+)["'`]/g,                    // import "y" (side effect)
];
// `import type { T } from "y"` is erased at compile time and loads nothing.
const TYPE_ONLY = /\bimport\s+type\b/;
// Dynamic forms. Whether these run at module load depends on WHERE they are,
// and that difference is load-bearing in this repository: the content audits
// pull server modules in at the top level —
//   const rp = await import(join(ROOT, "server/realtimePipeline.ts"));
// — while server/outOfBoxRules.ts keeps its `await import("./db")` inside the
// seeding function precisely so the module stays loadable without a database
// (its own comment says so). Only an unindented statement is followed: an
// indented `import()`/`require()` is inside a function body and does not run
// until something calls it. That is why `rules:evidence` runs to completion
// with the environment empty even though it imports outOfBoxRules.
const DYNAMIC_RES: RegExp[] = [
  /\brequire\s*\(\s*["'`]([^"'`]+)["'`]\s*\)/g,         // require("y")
  /\bimport\s*\(\s*["'`]([^"'`]+)["'`]\s*\)/g,          // import("y")
];
const JOINED_IMPORT = /\bimport\s*\(\s*join\s*\(\s*[A-Za-z_$][\w$]*\s*,\s*["'`]([^"'`]+)["'`]/g;

const closureCache = new Map<string, Map<string, string>>();  // entry → (file → importer)
/** Every file in this repository the entry can reach, with who pulled it in. */
function closure(entry: string): Map<string, string> {
  const hit = closureCache.get(entry); if (hit) return hit;
  const seen = new Map<string, string>([[entry, ""]]);
  const queue = [entry];
  while (queue.length) {
    const file = queue.shift()!;
    let src: string; try { src = readFileSync(file, "utf8"); } catch { continue; }
    const specs: string[] = [];
    for (const stmt of src.split("\n")) {
      if (TYPE_ONLY.test(stmt)) continue;
      for (const re of STATIC_RES) { re.lastIndex = 0; for (let m; (m = re.exec(stmt));) specs.push(m[1]); }
      if (/^\s/.test(stmt)) continue;                    // indented ⇒ inside a function body
      for (const re of DYNAMIC_RES) { re.lastIndex = 0; for (let m; (m = re.exec(stmt));) specs.push(m[1]); }
      JOINED_IMPORT.lastIndex = 0;
      for (let m; (m = JOINED_IMPORT.exec(stmt));) { const p = join(ROOT, m[1]); if (existsSync(p)) specs.push(p); }
    }
    for (const spec of specs) {
      const target = spec.startsWith(ROOT) ? spec : resolveLocal(spec, file);
      if (!target || seen.has(target)) continue;
      seen.set(target, file);
      queue.push(target);
    }
  }
  closureCache.set(entry, seen);
  return seen;
}
const DB_MODULE = join(ROOT, "server/db.ts");
/** The chain from the entry down to server/db.ts, for the failure message. */
function chainTo(entry: string, target: string): string {
  const seen = closure(entry);
  if (!seen.has(target)) return "";
  const parts: string[] = [];
  for (let f: string | undefined = target; f; f = seen.get(f) || undefined) { parts.unshift(relative(ROOT, f)); if (f === entry) break; }
  return parts.join(" → ");
}

// ── what a script command actually runs ─────────────────────────────────────
const RUNNERS = new Set(["node", "tsx", "npx", "c8", "ts-node"]);
const LOADS_ENV = /--env-file(-if-exists)?=/;
type Cmd = { entry: string; loadsEnv: boolean; text: string };
function commandsOf(script: string): Cmd[] {
  const out: Cmd[] = [];
  for (const seg of script.split(/&&|\|\||;|\|/)) {
    const words = seg.trim().split(/\s+/).filter(Boolean);
    // strip leading VAR=value assignments (NODE_ENV=production node …)
    let i = 0; while (i < words.length && /^[A-Z_][A-Z0-9_]*=/.test(words[i])) i++;
    if (i >= words.length) continue;
    const bin = words[i].split("/").pop()!;
    if (!RUNNERS.has(bin)) continue;
    let entry: string | null = null;
    for (const w of words.slice(i + 1)) {
      if (w.startsWith("-")) continue;
      const p = join(ROOT, w.replace(/^["']|["']$/g, ""));
      if (/\.(ts|tsx|mts|mjs|cjs|js)$/.test(w) && existsSync(p)) { entry = p; break; }
    }
    if (entry) out.push({ entry, loadsEnv: LOADS_ENV.test(seg), text: seg.trim() });
  }
  return out;
}

console.log("\n── 1. the finding: rules:pivots reaches server/db.ts, so it must load .env ──");
const pivots = commandsOf(scripts["rules:pivots"] ?? "");
ok(pivots.length === 1, `rules:pivots runs one entry file (${pivots.map((c) => relative(ROOT, c.entry)).join(", ") || "none found"})`);
if (pivots.length === 1) {
  const chain = chainTo(pivots[0].entry, DB_MODULE);
  ok(chain !== "", `…and its import graph reaches server/db.ts: ${chain || "NOT REACHED — this gate would be vacuous"}`);
  ok(pivots[0].loadsEnv, `…so the script loads the env file: \`${scripts["rules:pivots"]}\``);
}

console.log("\n── 2. and so does every other DB-backed package script ──");
let dbBacked = 0, envFree = 0;
for (const [name, script] of Object.entries(scripts)) {
  for (const cmd of commandsOf(script)) {
    const rel = relative(ROOT, cmd.entry);
    const reaches = closure(cmd.entry).has(DB_MODULE);
    if (!reaches) { envFree++; continue; }
    dbBacked++;
    ok(cmd.loadsEnv, `${name} → ${rel} reaches server/db.ts, and loads .env${cmd.loadsEnv ? "" : ` — add --env-file-if-exists=.env (${chainTo(cmd.entry, DB_MODULE)})`}`);
  }
}
// A floor, so a resolver that quietly stops resolving cannot turn this section
// into a no-op. Seven commands reach server/db.ts eagerly today; each was
// checked against the real thing (running it with DATABASE_URL unset either
// dies in server/db.ts or completes), and so were the ones that do not.
ok(dbBacked >= 5, `the walk found ${dbBacked} DB-backed script commands (and ${envFree} that touch no database) — if this collapses, the resolver stopped resolving`);

console.log("\n── 3. the flag is the one Node actually understands ──");
// --env-file-if-exists lands in Node 22.9; GETTING_STARTED.md says so, because
// on Node 20 the flag itself is what fails ("bad option"), not the script.
const wrong = Object.entries(scripts).filter(([, s]) => /--env-file[= ]/.test(s) && !/--env-file-if-exists=/.test(s) && !/--env-file=/.test(s));
ok(wrong.length === 0, `no script misspells the env-file flag (${wrong.map(([n]) => n).join(", ") || "none"})`);
ok(/--env-file-if-exists/.test(readFileSync(join(ROOT, "GETTING_STARTED.md"), "utf8")),
  "GETTING_STARTED.md still names the Node version these flags need (they are a 'bad option' error below it)");

console.log(`\n═══════════════════════════════════════════════════\n  Package script env-file coverage: ${passed} passed, ${failed} failed\n═══════════════════════════════════════════════════`);
if (failed) { for (const f of fails) console.log(`  - ${f}`); process.exit(1); }
