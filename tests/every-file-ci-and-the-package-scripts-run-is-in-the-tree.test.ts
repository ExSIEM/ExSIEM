/** ExSIEM — release regression test. */
/**
 * Every file the CI workflows, the package scripts and the Dockerfiles name is
 * in the tree.
 *
 * An external assessment of 2.1399.0 (EXSIEM-109-001…003) reported 389 of
 * 1,041 explicit CI test/tool paths missing, `tools/`, `tsconfig.json`,
 * `vite.config.ts` and `uninstall.sh` deleted, and `db:migrate`, `check`,
 * `build` and the test scripts failing. The repository had none of that: the
 * archive it was given was this tree cut off part-way — every file from
 * `tests/offense-status-on-the-page.test.ts` onward in byte order (position
 * 2,139 of 2,701) was absent, which is all 548 "deleted" files and nothing
 * else. But it showed what such a tree does: every `run:` naming a missing
 * file fails on its own, deep in a job, and nothing says the TREE is short.
 *
 * So this gate resolves every repository path a workflow `run:` line, a package
 * script or a Dockerfile COPY names, and fails naming the missing ones — one
 * line instead of 389 broken steps. Its own extractor is checked on a written
 * sample, so a pattern that stopped matching cannot pass by finding nothing.
 *
 * Usage: npx tsx tests/every-file-ci-and-the-package-scripts-run-is-in-the-tree.test.ts
 */
import { existsSync, readFileSync, readdirSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
// The rules live in one place, shared with tools/check-release-zip.mjs, which
// applies them to a zip before it is sent — so the checkout and the zip are
// held to the same list.
import { pathsIn, copySources, copySourceFound, DOCKERFILES } from "../tools/lib/release-tree.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); } else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

/** The paths, of those given, that are not in the tree. */
const missingFrom = (paths: string[]): string[] => paths.filter((p) => !existsSync(join(ROOT, p)));
/** Whether a COPY source exists in the repository root or the Dockerfile's own directory (its build context). */
function copySourceExists(src: string, dockerfileDir: string): boolean {
  return copySourceFound(src, dockerfileDir, {
    exists: (p: string) => existsSync(join(ROOT, p)),
    listDir: (d: string) => { try { return readdirSync(join(ROOT, d)); } catch { return null; } },
  });
}

/** A Dockerfile's COPY sources that are in neither the repository root nor its own directory. */
function missingCopies(dockerfile: string, dockerfileDir: string): string[] {
  return copySources(dockerfile).filter((src) => !copySourceExists(src, dockerfileDir));
}

console.log("\n1. the extractor finds what it should, and only that");
{
  const sample = [
    "        run: npx tsx tests/a-real-gate.test.ts",
    "        run: node tools/db-push.cjs && bash deploy/entrypoint.sh",
    '        run: SESSION_SECRET=x npx tsx tests/b.test.ts "$HOME/tests/c.test.ts" ${{ inputs.f }}/tools/d.cjs ./dist/e.js',
    "        run: npx tsx tests/glob-*.test.ts",
  ].join("\n");
  const got = pathsIn(sample);
  ok(JSON.stringify(got) === JSON.stringify(["tests/a-real-gate.test.ts", "tools/db-push.cjs", "deploy/entrypoint.sh", "tests/b.test.ts"]),
    `a run: line's repository paths are found; $HOME/…, \${{ }}/…, ./dist/… and globs are not (${JSON.stringify(got)})`);
  ok(JSON.stringify(copySources("FROM node AS b\nCOPY package*.json tsconfig.json ./\nCOPY --chown=a:a tools/ ./tools/\nCOPY --from=b /app/dist ./dist")) === JSON.stringify(["package*.json", "tsconfig.json", "tools/"]),
    "a Dockerfile's COPY sources: flags dropped, the destination dropped, --from stages skipped");
  ok(JSON.stringify(missingFrom(["tests/no-such-gate.test.ts", "package.json", "tools/no-such-tool.cjs"])) === JSON.stringify(["tests/no-such-gate.test.ts", "tools/no-such-tool.cjs"]),
    "a referenced path that is not in the tree is reported; one that is, is not");
  ok(JSON.stringify(missingCopies("FROM node\nCOPY package*.json tsconfig.json no-such-config.ts ./\nCOPY tools/ ./tools/", ".")) === JSON.stringify(["no-such-config.ts"]),
    "a Dockerfile copying a file that is not in the tree is reported, by name");
  ok(!copySourceExists("no-such-file.json", ".") && copySourceExists("package*.json", ".") && copySourceExists("tools/", "."),
    "a COPY source that is not there is caught; a glob that matches and a directory that exists are not");
}

console.log("\n2. every file the workflows and package scripts run is in the tree");
{
  const wfDir = join(ROOT, ".github", "workflows");
  const refs: Array<[string, string]> = [];
  for (const f of readdirSync(wfDir).filter((n) => /\.ya?ml$/.test(n)).sort()) {
    readFileSync(join(wfDir, f), "utf8").split("\n").forEach((line, i) => { for (const p of pathsIn(line)) refs.push([`.github/workflows/${f}:${i + 1}`, p]); });
  }
  const pkg = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8"));
  for (const [name, cmd] of Object.entries<string>(pkg.scripts ?? {})) for (const p of pathsIn(cmd)) refs.push([`package.json scripts.${name}`, p]);
  const absent = new Set(missingFrom([...new Set(refs.map(([, p]) => p))]));
  const missing = refs.filter(([, p]) => absent.has(p));
  ok(refs.length > 1000, `${refs.length} file references found in the workflows and package scripts (more than 1,000 — the extractor is reading them)`);
  ok(missing.length === 0, `every one is in the tree${missing.length ? ` — ${missing.length} missing: ${missing.slice(0, 12).map(([w, p]) => `${w} ${p}`).join(" | ")}` : ""}`);
  ok(["tools/db-push.cjs", "tools/run-tests.cjs", "tests/smoke.test.ts", "tests/security-regression.test.ts"].every((p) => refs.some(([, r]) => r === p)),
    "…including the ones the assessed archive lacked: tools/db-push.cjs, tools/run-tests.cjs, tests/smoke.test.ts, tests/security-regression.test.ts");
}

console.log("\n3. every file a Dockerfile copies is in the tree");
{
  const dockerfiles = DOCKERFILES.filter((f) => existsSync(join(ROOT, f)));
  const missing: string[] = [];
  let n = 0;
  for (const f of dockerfiles) {
    const text = readFileSync(join(ROOT, f), "utf8");
    n += copySources(text).length;
    for (const src of missingCopies(text, dirname(f))) missing.push(`${f}: ${src}`);
  }
  ok(dockerfiles.length >= 4 && n > 20, `${dockerfiles.length} Dockerfiles, ${n} COPY sources read`);
  ok(missing.length === 0, `every COPY source is in the tree (tsconfig.json, vite.config.ts, tools/ among them)${missing.length ? ` — missing: ${missing.join(" | ")}` : ""}`);
}

console.log("\n4. CI runs this gate");
ok(/run: npx tsx tests\/every-file-ci-and-the-package-scripts-run-is-in-the-tree\.test\.ts/.test(readFileSync(join(ROOT, ".github/workflows/ci.yml"), "utf8")), "ci.yml runs this gate");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) for (const f of fails) console.log(`  - ${f}`);
process.exit(failed ? 1 : 0);
