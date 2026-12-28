/** ExSIEM — release regression test. */
/**
 * A running server says which commit it was built from.
 *
 * Several commits ship under one version number. The release report on c209b38
 * asked for a build hash beside the unchanged package version: from the screen,
 * "2.1406.0" could have been any of them. The build now records its commit
 * (tools/write-build-info.cjs → dist/build-info.json); the shell prints it
 * beside the version and GET /api/health returns it as `build`.
 *
 *   npx tsx tests/the-build-says-which-commit-it-is.test.ts   (no database)
 */
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { versionLabel, buildTitle } from "../client/src/lib/buildInfo";

const ROOT = path.resolve(import.meta.dirname, "..");
const read = (f: string) => fs.readFileSync(path.join(ROOT, f), "utf8");
const { buildInfo } = createRequire(import.meta.url)("../tools/write-build-info.cjs");
let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ ${m}`); } };

console.log("\n1. Where the commit comes from");
{
  const sha = "c209b38a1f0e4d5b6c7d8e9f00112233445566aa";
  const never = () => { throw new Error("git must not be asked"); };
  ok(buildInfo("/x", { BUILD_COMMIT: sha }, never).short === "c209b38", "BUILD_COMMIT (an image build, which has no .git)");
  ok(buildInfo("/x", { GITHUB_SHA: sha.toUpperCase() }, never).commit === sha, "GITHUB_SHA (CI), lower-cased");
  const fromGit = buildInfo("/x", {}, (a: string[]) => (a[0] === "rev-parse" ? sha : " M server/x.ts"));
  ok(fromGit.commit === sha && fromGit.dirty === true, "git itself — and a tree with uncommitted changes is marked");
  ok(buildInfo("/x", {}, (a: string[]) => (a[0] === "rev-parse" ? sha : "")).dirty === false, "a clean tree is not");
  const none = buildInfo("/x", { BUILD_COMMIT: "latest; rm -rf /" }, () => { throw new Error("not a repository"); });
  ok(none.commit === "" && none.short === "", "no git and nothing usable in the environment: no commit, and no failure — a value that is not a hash is not shown");
}

console.log("\n2. What the screen prints");
{
  ok(versionLabel("2.1406.0", "c209b38") === "v2.1406.0 · c209b38", "the version, then the commit");
  ok(versionLabel("2.1406.0", "c209b38+") === "v2.1406.0 · c209b38+" && /uncommitted changes/.test(buildTitle("c209b38+")), "a build from a changed tree carries a +, and the tooltip says what it means");
  ok(versionLabel("2.1406.0", "") === "v2.1406.0" && versionLabel("2.1406.0", "<script>") === "v2.1406.0", "no recorded commit: the version alone — never a placeholder");
}

console.log("\n3. The wiring");
{
  const pkg = JSON.parse(read("package.json"));
  ok(/node tools\/write-build-info\.cjs/.test(pkg.scripts.prebuild), "the record is written before Vite runs (prebuild)");
  const vite = read("vite.config.ts");
  ok(/__APP_BUILD__: JSON\.stringify\(appBuild\)/.test(vite) && /dist", "build-info\.json"/.test(vite), "Vite gives the shell the commit from that record");
  const shell = read("client/src/components/AppShell.tsx");
  ok(/v\{__APP_VERSION__\}\{BUILD_COMMIT \? ` · \$\{BUILD_COMMIT\}` : ""\}/.test(shell) && /data-testid="text-app-version"/.test(shell), "the shell prints it beside the version");
  ok(/typeof __APP_BUILD__ === "string"/.test(read("client/src/lib/buildInfo.ts")), "…through a guard, so rendering the shell without Vite's define step does not throw");
  const health = read("server/routes/health.ts");
  ok(/build: _appBuild,/.test(health) && /'dist', 'build-info\.json'/.test(health), "GET /api/health returns it as `build`");
  ok(/ARG BUILD_COMMIT=""\nENV BUILD_COMMIT=\$BUILD_COMMIT\nRUN npm run build/.test(read("Dockerfile")), "the image build can be told its commit");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} the-build-says-which-commit-it-is: ${passed} passed, ${failed} failed`);
process.exit(failed > 0 ? 1 : 0);
