/** ExSIEM — release regression test. */
/**
 * `run-tests.cjs --db-free` selects only tests that can run with no database.
 *
 * The selection used to read the test's own text for `requireLiveDb` or
 * `DATABASE_URL`. The 2.1406.0 release report ran that set with no database:
 * 44 of its files failed, each importing a module that imports server/db.ts.
 * tools/lib/db-free-selection.cjs follows the imports now. This checks the
 * rule on small fixtures written here, then on the real tree — including, for
 * a sample of what it selects, by loading the file's imports with no
 * DATABASE_URL in a child process.
 *
 *   npx tsx tests/the-db-free-set-needs-no-database.test.ts
 */
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";
import { spawnSync } from "node:child_process";

let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ ${m}`); } };
const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const { makeSelector, specifiersOf } = createRequire(import.meta.url)("../tools/lib/db-free-selection.cjs");

console.log("\n1. The rule, on a tree built here");
{
  const dir = mkdtempSync(join(tmpdir(), "exsiem-dbfree-"));
  const put = (p: string, s: string) => { mkdirSync(dirname(join(dir, p)), { recursive: true }); writeFileSync(join(dir, p), s); };
  put("server/db.ts", `if (!process.env.DB) throw new Error("no database"); export const db = 1;`);
  put("server/pure.ts", `export const two = 2;`);
  put("server/usesDb.ts", `import { db } from "./db"; export const x = db;`);
  put("server/viaTwo.ts", `import { x } from "./usesDb"; export const y = x;`);
  put("server/lazy.ts", `export async function later() { return (await import("./db")).db; }`);
  put("server/typeOnly.ts", `import type { db } from "./db"; export type T = typeof db; export const k = 1;`);
  put("shared/schema.ts", `export const t = 1;`);
  put("server/alias.ts", `import { t } from "@shared/schema"; import { db } from "./db"; export const z = [t, db];`);
  put("tools/helper.ts", `export async function collect() { return (await import("../server/usesDb")).x; }`);
  put("tests/a-pure.test.ts", `import { two } from "../server/pure"; console.log(two);`);
  put("tests/b-direct.test.ts", `import { db } from "../server/db"; console.log(db);`);
  put("tests/c-transitive.test.ts", `import { y } from "../server/viaTwo"; console.log(y);`);
  put("tests/d-dynamic.test.ts", `const m = await import("../server/usesDb"); console.log(m.x);`);
  put("tests/e-lazy.test.ts", `import { later } from "../server/lazy"; console.log(typeof later);`);
  put("tests/f-type-only.test.ts", `import { k } from "../server/typeOnly"; console.log(k);`);
  put("tests/g-helper.test.ts", `import { collect } from "../tools/helper"; console.log(typeof collect);`);
  put("tests/h-marker.test.ts", `process.env.DATABASE` + `_URL = "x"; console.log(1);`);
  put("tests/i-commented.test.ts", `// import { db } from "../server/db";\n/* import "../server/db"; */\nimport { two } from "../server/pure"; console.log(two);`);
  put("tests/j-alias.test.ts", `import { z } from "../server/alias"; console.log(z);`);
  put("tests/k-reads-source.test.ts", `import { readFileSync } from "node:fs"; console.log(readFileSync("server/db.ts", "utf8").length);`);
  const s = makeSelector(dir);
  const why = (f: string) => s.whyNeedsDatabase(join(dir, "tests", f)) as string | null;
  ok(why("a-pure.test.ts") === null, "a test of a pure module needs no database");
  ok(/imports server\/db\.ts$/.test(why("b-direct.test.ts") ?? ""), "a direct import of server/db.ts does");
  ok(why("c-transitive.test.ts") === "imports server/viaTwo.ts → server/usesDb.ts → server/db.ts", `two modules away does, and the chain is named  [${why("c-transitive.test.ts")}]`);
  ok(why("d-dynamic.test.ts") !== null, "the test's own `await import()` counts — it runs");
  ok(why("e-lazy.test.ts") === null, "a product module's deferred `await import()` does not — nothing loads until it is called");
  ok(why("f-type-only.test.ts") === null, "`import type` is erased and is not followed");
  ok(why("g-helper.test.ts") === "imports tools/helper.ts → server/usesDb.ts → server/db.ts", "a tools/ helper's dynamic import is followed (the route-inventory case)");
  ok(/^mentions DATABASE_URL/.test(why("h-marker.test.ts") ?? ""), "a file that names DATABASE_URL is out, as before");
  ok(why("i-commented.test.ts") === null, "an import inside a comment is not an import");
  ok(why("j-alias.test.ts") !== null, "the chain is followed past an @shared/ alias import");
  ok(why("k-reads-source.test.ts") === null, "reading server/db.ts as text is not importing it");
  ok(specifiersOf(`import a from "./a";\nexport * from './b';\nimport "./c";\nimport type { T } from "./t";\nconst d = require("./d");`, false).join() === "./a,./b,./c,./d", "specifiers: import, export-from, bare import, require — not import type");
  rmSync(dir, { recursive: true, force: true });
}

console.log("\n2. The real tree");
const selector = makeSelector(ROOT);
const tests = readdirSync(join(ROOT, "tests")).filter((f) => f.endsWith(".test.ts")).sort();
const free = tests.filter((f) => selector.whyNeedsDatabase(join(ROOT, "tests", f)) === null);
{
  // The 44 the report listed; a sample is enough to pin the class, and each is a different chain.
  for (const f of ["agent-rate-limit-per-credential.test.ts", "ai-agent-revocation.test.ts", "ai-model-pull-progress.test.ts", "route-inventory-stable.test.ts"]) {
    const w = selector.whyNeedsDatabase(join(ROOT, "tests", f));
    ok(typeof w === "string" && /server\/db\.ts$/.test(w), `${f} is not in the DB-free set  [${String(w).slice(0, 90)}]`);
  }
  ok(free.includes("module-size-ratchet.test.ts") && free.includes("one-clock.test.ts"), "tests that read sources and fixtures stay in it");
  ok(free.length > 400, `the set is still most of the source-reading gates  [${free.length} of ${tests.length}]`);
  const runner = readFileSync(join(ROOT, "tools/run-tests.cjs"), "utf8");
  ok(/require\("\.\/lib\/db-free-selection\.cjs"\)/.test(runner) && /files = files\.filter\(\(f\) => !why\.get\(f\)\);/.test(runner), "run-tests.cjs --db-free uses this selector");
  ok(!/return !DB_MARKERS\.some\(\(m\) => src\.includes\(m\)\);/.test(runner), "and no longer decides on the test's text alone");
}

console.log("\n3. What it selects really loads with no DATABASE_URL");
{
  // Every static import of 40 selected files (spread across the list), loaded in
  // one child with no database configured. A module that needs one throws here.
  const step = Math.max(1, Math.floor(free.length / 40));
  const sample = free.filter((_, i) => i % step === 0).slice(0, 40);
  const mods = new Set<string>();
  for (const f of sample) {
    const src = readFileSync(join(ROOT, "tests", f), "utf8");
    for (const spec of specifiersOf(src, false) as string[]) if (/^\.\.\/(server|shared)\//.test(spec)) mods.add(spec);
  }
  const list = [...mods].sort();
  const script = join(ROOT, "tests", `.dbfree-probe-${process.pid}.mts`);
  writeFileSync(script, `const bad: string[] = [];\nfor (const m of ${JSON.stringify(list)}) { try { await import(m); } catch (e: any) { bad.push(m + ": " + String(e?.message ?? e).slice(0, 80)); } }\nconsole.log("PROBE " + JSON.stringify(bad));\nprocess.exit(0);\n`);
  const env = { ...process.env }; delete env.DATABASE_URL;
  const r = spawnSync("npx", ["tsx", script], { cwd: ROOT, env, encoding: "utf8", timeout: 240_000 });
  rmSync(script, { force: true });
  const line = (r.stdout ?? "").split("\n").find((l) => l.startsWith("PROBE "));
  const bad: string[] = line ? JSON.parse(line.slice(6)) : [`probe did not report: ${(r.stderr ?? "").slice(-200)}`];
  ok(bad.length === 0, `${list.length} product modules imported by ${sample.length} selected tests all load without a database  [${bad.slice(0, 3).join(" | ")}]`);
}

console.log("\n4. A file that says it needs longer than the limit gets it");
{
  // The same report ran the suite at 60 s a file; five "failures" were the limit.
  const { declaredSeconds, timeLimitMs, MAX_DECLARED_SECONDS } = createRequire(import.meta.url)("../tools/lib/test-time-limit.cjs");
  const dir = mkdtempSync(join(tmpdir(), "exsiem-limit-"));
  const put = (name: string, body: string) => { writeFileSync(join(dir, name), body); return join(dir, name); };
  const slow = put("slow.test.ts", "/** ExSIEM — release regression test. */\n/**\n * Lints the tree.\n *\n * @needs-seconds 900 — it is the work.\n */\nconsole.log(1);\n");
  const plain = put("plain.test.ts", "/** ExSIEM — release regression test. */\nconsole.log(1);\n");
  const late = put("late.test.ts", "x".repeat(5000) + "\n// @needs-seconds 900\n");
  const greedy = put("greedy.test.ts", "// @needs-seconds 99999\n");
  ok(declaredSeconds(slow) === 900 && declaredSeconds(plain) === 0, "a declaration in the leading comment is read; no declaration is 0");
  ok(declaredSeconds(late) === 0, "a declaration buried past the head of the file is not one");
  ok(declaredSeconds(greedy) === MAX_DECLARED_SECONDS, `a declaration is capped  [${MAX_DECLARED_SECONDS} s]`);
  ok(timeLimitMs(slow, 60_000) === 900_000, "at a 60 s run limit, a file that needs 900 s gets 900 s");
  ok(timeLimitMs(slow, 1_200_000) === 1_200_000 && timeLimitMs(plain, 60_000) === 60_000, "a declaration never shortens a limit, and an undeclared file keeps the run's");
  rmSync(dir, { recursive: true, force: true });
  ok(/timeLimitMs\(full, timeoutMs\)/.test(readFileSync(join(ROOT, "tools/run-tests.cjs"), "utf8")), "run-tests.cjs kills a file at its own limit");
  for (const [f, min] of [["lint-ratchet", 600], ["comment-only-assertions", 600], ["lint-ratchet-pool-matches-serial", 180], ["mock-seclog-firehose", 180], ["docker-trial-sets-itself-up", 180], ["async-handlers-answer-on-throw", 180]] as const)
    ok(declaredSeconds(join(ROOT, "tests", `${f}.test.ts`)) >= min, `${f} declares what it needs  [${declaredSeconds(join(ROOT, "tests", `${f}.test.ts`))} s]`);
}

console.log("\n5. A browser test finds the browser the host has");
{
  // Two more of that report's failures: "Executable doesn't exist", on a host with /usr/bin/chromium.
  const b = await import("./_browser");
  const only = (...have: string[]) => (p: string) => have.includes(p);
  ok(b.browserExecutable({}, only("/usr/bin/chromium"), "/pw/chrome") === "/usr/bin/chromium", "a system Chromium is used when Playwright's download is absent");
  ok(b.browserExecutable({}, only("/usr/bin/chromium", "/pw/chrome"), "/pw/chrome") === undefined, "Playwright's own download wins over a system browser (what CI installs)");
  ok(b.browserExecutable({}, only(b.SANDBOX_BROWSER, "/pw/chrome"), "/pw/chrome") === b.SANDBOX_BROWSER, "the sandbox image's browser is used where it exists");
  ok(b.browserExecutable({ EXSIEM_TEST_CHROMIUM: "/x/chrome" }, only("/x/chrome", "/pw/chrome", "/usr/bin/chromium"), "/pw/chrome") === "/x/chrome", "an explicit EXSIEM_TEST_CHROMIUM outranks everything");
  ok(b.browserExecutable({ EXSIEM_TEST_CHROMIUM: "/gone" }, only("/usr/bin/chromium"), "/pw/chrome") === "/usr/bin/chromium", "…unless it names a file that is not there");
  ok(b.browserExecutable({}, () => false, "/pw/chrome") === undefined && /playwright install chromium/.test(b.NO_BROWSER_HELP), "with no browser at all the launch fails with how to get one");
  for (const f of ["keyboard-shortcut-collision.test.ts", "exsiem-attribution-browser.test.ts", "offense-queue-respond-inline.e2e.ts", "sso-connector-signin.e2e.ts"]) {
    const t = readFileSync(join(ROOT, "tests", f), "utf8");
    ok(/browserLaunchOptions\(/.test(t) && !/existsSync\("?\/opt\/pw-browsers|SANDBOX_CHROMIUM/.test(t), `${f} asks the shared helper`);
  }
}

console.log(`\n${failed === 0 ? "✅" : "❌"} the-db-free-set-needs-no-database: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
