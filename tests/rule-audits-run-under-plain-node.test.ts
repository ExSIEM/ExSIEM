/** ExSIEM — release regression test. */
/**
 * Every rule audit runs when started the way its own header says — `node tools/rule-….mjs`.
 *
 * The audits load the rule library (and some the pipeline), which is
 * TypeScript with extensionless imports. Plain `node` cannot load it, so
 * `node tools/rule-reachability-audit.mjs` and `node tools/rule-name-collision-audit.mjs`
 * died with ERR_MODULE_NOT_FOUND before auditing anything — the package.json
 * scripts ran them under tsx, but the headers (and anyone following them) did
 * not. Each audit now calls runUnderTsx (tools/lib/run-under-tsx.mjs) first,
 * which re-runs it under tsx when it was started without.
 *
 *   1. every tools/rule-*.mjs that loads server code calls runUnderTsx before
 *      it, and loads server code only dynamically (a static import is resolved
 *      before any line runs, so no relaunch could precede it);
 *   2. the name-collision audit, started with plain `node`, exits 0 and audits.
 *
 * Shown to fail: without the runUnderTsx line the plain-node run exits 1 with
 * ERR_MODULE_NOT_FOUND, and section 1 names the file.
 */
import { spawnSync } from "node:child_process";
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); } else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n=== 1. every audit that loads server code relaunches under tsx first ===");
const audits = readdirSync(join(ROOT, "tools")).filter((f) => /^rule-.*\.mjs$/.test(f)).sort();
for (const f of audits) {
  const src = readFileSync(join(ROOT, "tools", f), "utf8");
  // `import("../server/…")`, `import(ROOT + "/server/…")`, `import(join(ROOT, "server/…"))`, `from "../server/…"`.
  const SERVER = "\\s*(?:join\\(ROOT,\\s*|ROOT \\+ )?[\"'\\x60](?:\\.\\.)?\\/?server\\/";
  const loadsServer = new RegExp("(?:import\\(|from )" + SERVER).test(src);
  if (!loadsServer) continue;
  const relaunch = src.search(/^runUnderTsx\(import\.meta\.url\);/m);
  const firstLoad = src.search(new RegExp("import\\(" + SERVER));
  const staticImport = /^import [^;]*from ["']\.\.\/server\//m.test(src);
  ok(relaunch >= 0 && (firstLoad < 0 || relaunch < firstLoad) && !staticImport,
    `${f}: runUnderTsx precedes every server load${staticImport ? " (has a STATIC server import)" : ""}`);
}

console.log("\n=== 2. started with plain node, an audit runs ===");
{
  const r = spawnSync(process.execPath, [join(ROOT, "tools", "rule-name-collision-audit.mjs"), "--rule", "Mimecast URL Protect Blocked a Malicious Link Click"],
    { cwd: ROOT, encoding: "utf8", timeout: 300_000, env: { ...process.env, EXSIEM_UNDER_TSX: "" } });
  const out = `${r.stdout}${r.stderr}`;
  ok(r.status === 0 && !/ERR_MODULE_NOT_FOUND|ERR_UNKNOWN_FILE_EXTENSION/.test(out), `node tools/rule-name-collision-audit.mjs exits 0  [${r.status}${/ERR_\w+/.exec(out)?.[0] ? ` ${/ERR_\w+/.exec(out)![0]}` : ""}]`);
  ok(/Mimecast URL Protect/.test(out), "…and audited the rule it was asked about");
}

console.log(`\n${failed ? "❌" : "✅"} rule-audits-run-under-plain-node: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
