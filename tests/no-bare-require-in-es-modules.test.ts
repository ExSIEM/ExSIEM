/** ExSIEM — release regression test. */
/**
 * The server is ES modules, and the production bundle (esbuild --format=esm)
 * has no `require`: calling it throws "Dynamic require of … is not supported".
 * Under tsx — which is how every test runs — `require` quietly exists. So a
 * bare require() works in every test and fails in production.
 *
 * Security review of 2.1405.0 (2026-11-21, P7) found one: the cold-storage key
 * FILE was read with require("node:fs"), so a deployment configured with only
 * EXSIEM_COLD_MASTER_KEY_FILE — what the installer writes — had no key. Looking
 * for the same mistake found it in five more files: the three Google Cloud
 * storage routes, the cluster-CIDR allow-list in the SSRF guard (always
 * "false"), the AI audit log's prompt hash, the log directory's write test and
 * the cold reader's CPU count.
 *
 * Two halves: no bare require() call anywhere in the server's modules, asked of
 * the TypeScript parser rather than a regular expression; and the two that
 * matter most are run from a real ESM bundle under plain node.
 */
import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import ts from "typescript";

let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };
const root = path.join(import.meta.dirname, "..");

console.log("=== 1. no bare require() call in the server's ES modules ===");
const files = execFileSync("git", ["ls-files", "server", "shared"], { cwd: root, encoding: "utf8" })
  .split("\n").filter((f) => /\.(ts|mts)$/.test(f) && !/\.d\.ts$/.test(f));
const found: string[] = [];
for (const f of files) {
  const text = fs.readFileSync(path.join(root, f), "utf8");
  if (!text.includes("require(")) continue;
  const sf = ts.createSourceFile(f, text, ts.ScriptTarget.Latest, true);
  // A file that makes its own with createRequire(import.meta.url) may call it.
  let ownRequire = false;
  const visitDecl = (n: ts.Node) => {
    if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.name.text === "require") ownRequire = true;
    ts.forEachChild(n, visitDecl);
  };
  visitDecl(sf);
  if (ownRequire) continue;
  const visit = (n: ts.Node) => {
    if (ts.isCallExpression(n) && ts.isIdentifier(n.expression) && n.expression.text === "require") {
      found.push(`${f}:${sf.getLineAndCharacterOfPosition(n.getStart()).line + 1}  ${n.getText().slice(0, 60)}`);
    }
    ts.forEachChild(n, visit);
  };
  visit(sf);
}
ok(files.length > 500, `parsed the server and shared sources (${files.length} files)`);
ok(found.length === 0, `no module calls a bare require() (${found.length})${found.length ? ":\n      " + found.join("\n      ") : ""}`);

console.log("\n=== 2. the cold-storage key file loads from a real ESM bundle, under plain node ===");
const work = fs.mkdtempSync(path.join(os.tmpdir(), "esm-req-"));
const esbuild = path.join(root, "node_modules/.bin/esbuild");
function bundle(entry: string, out: string) {
  const r = spawnSync(esbuild, [entry, "--platform=node", "--packages=external", "--bundle", "--format=esm", `--outfile=${out}`, "--log-level=error"], { cwd: root, encoding: "utf8" });
  if (r.status !== 0) throw new Error(`esbuild failed: ${r.stderr}`);
}
function runNode(script: string, env: Record<string, string>) {
  const f = path.join(work, `run-${Math.random().toString(36).slice(2)}.mjs`);
  fs.writeFileSync(f, script);
  // node_modules is found by walking up from the bundle's directory, as in production (dist/ beside node_modules/).
  return spawnSync(process.execPath, [f], { cwd: root, encoding: "utf8", env: { PATH: process.env.PATH ?? "", NODE_PATH: path.join(root, "node_modules"), LOG_DIR: work, ...env } });
}
try {
  const outDir = path.join(root, "dist", ".gate-esm"); fs.mkdirSync(outDir, { recursive: true });
  const coldJs = path.join(outDir, "cold.mjs"), ssrfJs = path.join(outDir, "ssrf.mjs");
  bundle("server/coldTierEncryption.ts", coldJs);
  const keyFile = path.join(work, "cold.key"); const key = "ab".repeat(32);
  fs.writeFileSync(keyFile, key + "\n", { mode: 0o600 });
  const r = runNode(`import { getColdMasterKey } from ${JSON.stringify(coldJs)};\nconst k = getColdMasterKey();\nconsole.log("KEY=" + (k ? k.toString("hex") : "none"));\nprocess.exit(0);`, { EXSIEM_COLD_MASTER_KEY_FILE: keyFile });
  const got = /KEY=(\w+)/.exec(r.stdout ?? "")?.[1];
  ok(got === key, `with ONLY EXSIEM_COLD_MASTER_KEY_FILE set, the bundle returns the key in the file (${got === key ? "32 bytes" : got ?? (r.stderr ?? "").trim().split("\n").slice(-1)[0]})`);
  ok(!/Dynamic require|failed to read EXSIEM_COLD_MASTER_KEY_FILE/.test((r.stdout ?? "") + (r.stderr ?? "")), "…with no \"Dynamic require\" and no \"failed to read\" in its output");

  console.log("\n=== 3. the cluster-CIDR allow-list works from the bundle too ===");
  bundle("server/lib/ssrfGuard.ts", ssrfJs);
  const r2 = runNode(`import { clusterCidrAllows } from ${JSON.stringify(ssrfJs)};\nconsole.log("IN=" + clusterCidrAllows("10.20.30.40") + " OUT=" + clusterCidrAllows("203.0.113.9"));\nprocess.exit(0);`, { EXSIEM_CLUSTER_PRIVATE_CIDRS: "10.0.0.0/8" });
  ok(/IN=true OUT=false/.test(r2.stdout ?? ""), `an address inside EXSIEM_CLUSTER_PRIVATE_CIDRS is allowed and one outside is not (${(r2.stdout ?? "").trim().split("\n").slice(-1)[0] || (r2.stderr ?? "").trim().split("\n").slice(-1)[0]}) — in the bundle this was always false`);
  const r3 = runNode(`import { clusterCidrAllows } from ${JSON.stringify(ssrfJs)};\nconsole.log("UNSET=" + clusterCidrAllows("10.20.30.40"));\nprocess.exit(0);`, {});
  ok(/UNSET=false/.test(r3.stdout ?? ""), "with the setting unset nothing is allowed by it");
  fs.rmSync(outDir, { recursive: true, force: true });
} finally {
  fs.rmSync(work, { recursive: true, force: true });
}

console.log(`\n=== no-bare-require-in-es-modules: ${passed} passed, ${failed} failed ===`);
process.exit(failed ? 1 : 0);
