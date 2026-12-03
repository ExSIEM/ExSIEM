/**
 * The rule audits (tools/rule-*.mjs) load the rule library and the pipeline,
 * which are TypeScript with extensionless imports — plain `node` cannot load
 * them (ERR_MODULE_NOT_FOUND on the first `import "./x"` inside a .ts file).
 * Their package.json scripts run them under tsx, but the audits' own headers
 * said `node tools/…`, and run that way they crashed instead of auditing.
 *
 * Called first thing in an audit: under tsx it returns and the audit runs;
 * under plain node it re-runs the same file, with the same arguments, under
 * tsx's own CLI (resolved through the package, so npm and pnpm installs work
 * alike) and exits with that run's status.
 */
import { spawnSync } from "node:child_process";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

export function runUnderTsx(metaUrl) {
  if (process.execArgv.some((a) => /tsx/.test(a)) || process.env.EXSIEM_UNDER_TSX === "1") return;
  const cli = createRequire(metaUrl).resolve("tsx/cli");
  const r = spawnSync(process.execPath, [cli, fileURLToPath(metaUrl), ...process.argv.slice(2)], {
    stdio: "inherit", env: { ...process.env, EXSIEM_UNDER_TSX: "1" },
  });
  if (r.error) { console.error(`could not start tsx for ${fileURLToPath(metaUrl)}: ${r.error.message}`); process.exit(2); }
  process.exit(r.status ?? 1);
}
