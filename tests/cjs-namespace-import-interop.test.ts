/**
 * `import * as X from "<CommonJS package>"` must expose every member the code
 * uses — under Node's ESM loader, not just under a bundler.
 *
 * dist/index.js is ESM with packages external, so Node itself resolves each
 * import at runtime. For a CommonJS package the namespace object carries only
 * the names cjs-module-lexer can statically detect; anything assigned
 * dynamically is reachable ONLY through `.default` (= module.exports).
 * ldapjs builds its exports that way, so `ldap.createClient` was undefined in
 * production and every LDAP test/sync threw — tsc was happy (the .d.ts says it
 * exists), the bundler was happy, and only the running server was not.
 *
 * This walks server/ for namespace imports of non-builtin packages, imports
 * each package exactly as Node does, and fails when a used member is absent
 * from the namespace but present on .default (the interop trap). Members that
 * are absent from both are type-only uses and ignored.
 *
 * Run: npx tsx tests/cjs-namespace-import-interop.test.ts
 */
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { builtinModules, createRequire } from "node:module";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const requireFromRoot = createRequire(join(ROOT, "package.json"));
let passed = 0, failed = 0;
const ok = (c: boolean, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };

const files: string[] = [];
(function walk(d: string) {
  for (const f of readdirSync(d)) {
    const p = join(d, f); const st = statSync(p);
    if (st.isDirectory()) walk(p); else if (/\.ts$/.test(f) && !/\.d\.ts$/.test(f)) files.push(p);
  }
})(join(ROOT, "server"));

const uses = new Map<string, { members: Set<string>; files: Set<string> }>();
for (const f of files) {
  const src = readFileSync(f, "utf8");
  for (const m of src.matchAll(/^import \* as (\w+) from ["']([^"']+)["'];?/gm)) {
    const [, alias, pkg] = m;
    if (pkg.startsWith(".") || pkg.startsWith("@shared") || pkg.startsWith("node:") || builtinModules.includes(pkg)) continue;
    const members = [...src.matchAll(new RegExp(`\\b${alias}\\.([A-Za-z_$][\\w$]*)`, "g"))].map((x) => x[1]);
    const e = uses.get(pkg) ?? { members: new Set(), files: new Set() };
    members.forEach((x) => e.members.add(x)); e.files.add(f.replace(ROOT + "/", ""));
    uses.set(pkg, e);
  }
}
ok(uses.size >= 1, `found namespace imports of ${uses.size} package(s): ${[...uses.keys()].join(", ")} (an empty scan would be vacuous)`);
// Guarding the guard: the scanner must recognise the broken shape when it exists.
{
  const probe = 'import * as ldap from "ldapjs";\nconst c = ldap.createClient({});\n';
  const m = [...probe.matchAll(/^import \* as (\w+) from ["']([^"']+)["'];?/gm)];
  ok(m.length === 1 && m[0][2] === "ldapjs", "the scanner matches the exact import shape that broke (`import * as ldap from \"ldapjs\"`)");
}

async function main() {
  for (const [pkg, { members, files }] of uses) {
    let ns: any;
    try { ns = await import(requireFromRoot.resolve(pkg)); } catch (e: any) { ok(false, `${pkg}: could not be imported the way Node does at runtime (${e.message.split("\n")[0]})`); continue; }
    const missing = [...members].filter((m) => !(m in ns) && m !== "default");
    const trapped = missing.filter((m) => ns.default && typeof ns.default === "object" || typeof ns.default === "function" ? (m in ns.default) : false);
    ok(trapped.length === 0, `${pkg}: every used member is on the ESM namespace, not hidden on .default${trapped.length ? " — " + trapped.join(", ") + " (used in " + [...files].join(", ") + ")" : ""}`);
  }
  // The specific fix: ldapjs is imported by default, and createClient is callable.
  const ls = readFileSync(join(ROOT, "server/ldapSync.ts"), "utf8");
  ok(/^import ldap from "ldapjs";/m.test(ls) && !/^import \* as ldap from "ldapjs";/m.test(ls), "ldapSync.ts uses a default import for ldapjs");
  const ldapDefault: any = (await import(requireFromRoot.resolve("ldapjs"))).default;
  ok(typeof ldapDefault?.createClient === "function", "ldapjs default export exposes createClient (what the fixed import binds to)");

  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed) process.exit(1);
  console.log("✅ no CommonJS namespace-import interop traps in server/.");
}
main().catch((e) => { console.error(e); process.exit(1); });
