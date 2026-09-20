/**
 * The forward spool must follow the same default rule as the batch writer.
 *
 * docs/CONFIGURATION.md promises INGEST_SPOOL_ENABLED is "`true` in
 * production, off elsewhere", and batchLogWriter.ts honours exactly that
 * (B42-P1-01: production keeps the spool unless the operator opts out with
 * "false"). ingestForwarder.ts read the same variable with a different rule —
 * the literal "true" only — so a production INGEST node with the flag unset ran
 * with no spool at all: forward-buffer overflow was shed instead of spilled,
 * and a restart during a manager outage vaporised the in-memory backlog. Same
 * flag, same documentation, two behaviours, on the one role whose whole job is
 * to hold logs through an outage. (M-10, "enable forwarding spool durability
 * by default in production".)
 *
 * Pinned three ways: the exported resolver's matrix in-process, the module's
 * own constant in child processes (the constant is fixed at import, so each
 * environment gets a fresh process), and a source pin that the two modules
 * spell the rule identically so they cannot drift apart again.
 *
 * Run: npx tsx tests/forward-spool-production-default.test.ts
 */
import { spawnSync } from "child_process";
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://exsiem:exsiem@localhost:5432/exsiem";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-32-chars-long";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const { resolveForwardSpoolEnabled } = await import("../server/ingestForwarder");

console.log("\n── 1. The resolver's matrix ──");
const matrix: Array<[string | undefined, string | undefined, boolean, string]> = [
  ["production", undefined, true,  "production + unset → ENABLED (the documented default)"],
  ["production", "false",   false, "production + \"false\" → disabled (the explicit opt-out)"],
  ["production", "true",    true,  "production + \"true\" → enabled"],
  ["development", undefined, false, "development + unset → disabled (dev/test byte-compat)"],
  ["development", "true",   true,  "development + \"true\" → enabled (\"true\" works anywhere)"],
  ["development", "false",  false, "development + \"false\" → disabled"],
  [undefined, undefined,    false, "NODE_ENV unset + flag unset → disabled"],
  ["production", "TRUE",    false, "production + \"TRUE\" → disabled — an explicit non-\"true\" value is an opt-out, exactly as batchLogWriter treats it"],
];
for (const [nodeEnv, flag, want, label] of matrix) {
  const env: NodeJS.ProcessEnv = {};
  if (nodeEnv !== undefined) env.NODE_ENV = nodeEnv;
  if (flag !== undefined) env.INGEST_SPOOL_ENABLED = flag;
  ok(resolveForwardSpoolEnabled(env) === want, label);
}

console.log("\n── 2. The module's own constant, in fresh processes ──");
// The module-level FWD_SPOOL_ENABLED is evaluated at import, so each cell of
// the matrix needs its own process. Only the wiring is under test here (the
// resolver above already covers the table), so two cells suffice: the
// documented production default, and the opt-out.
function childSays(env: Record<string, string | undefined>): string {
  // A .then chain, not top-level await: `tsx -e` evaluates as CommonJS.
  const code = `import(${JSON.stringify(join(root, "server", "ingestForwarder.ts"))}).then((m) => { console.log("SPOOL=" + m.forwardSpoolEnabled()); process.exit(0); });`;
  const childEnv: Record<string, string> = {};
  for (const [k, v] of Object.entries({ ...process.env, ...env })) if (v !== undefined) childEnv[k] = v;
  const r = spawnSync("npx", ["tsx", "-e", code], { cwd: root, env: childEnv, encoding: "utf8", timeout: 120_000 });
  const m = /SPOOL=(true|false)/.exec(r.stdout + r.stderr);
  return m ? m[1] : `no answer (status ${r.status}): ${(r.stderr || "").slice(-400)}`;
}
ok(childSays({ NODE_ENV: "production", INGEST_SPOOL_ENABLED: undefined }) === "true",
  "a production process with INGEST_SPOOL_ENABLED unset reports forwardSpoolEnabled() === true");
ok(childSays({ NODE_ENV: "production", INGEST_SPOOL_ENABLED: "false" }) === "false",
  "a production process with INGEST_SPOOL_ENABLED=false reports forwardSpoolEnabled() === false");
ok(childSays({ NODE_ENV: "development", INGEST_SPOOL_ENABLED: undefined }) === "false",
  "a development process with the flag unset reports forwardSpoolEnabled() === false");

console.log("\n── 3. One rule, spelled the same in both modules ──");
{
  const fwd = readFileSync(join(root, "server", "ingestForwarder.ts"), "utf8");
  const bw = readFileSync(join(root, "server", "batchLogWriter.ts"), "utf8");
  const RULE = /INGEST_SPOOL_ENABLED === "true"\s*\|\|\s*\(\s*(?:process\.)?env\.INGEST_SPOOL_ENABLED === undefined && (?:process\.)?env\.NODE_ENV === "production"\)/;
  ok(RULE.test(bw), "batchLogWriter.ts spells the rule: \"true\" anywhere, or unset in production");
  ok(RULE.test(fwd), "ingestForwarder.ts spells the identical rule");
  ok(/const FWD_SPOOL_ENABLED = resolveForwardSpoolEnabled\(process\.env\);/.test(fwd),
    "…and the forwarder's module constant is derived from the exported resolver, not a second copy");
  ok(!/const FWD_SPOOL_ENABLED = process\.env\.INGEST_SPOOL_ENABLED === "true";/.test(fwd),
    "the literal-\"true\"-only constant is gone");
  const cfg = readFileSync(join(root, "docs", "CONFIGURATION.md"), "utf8");
  const spoolSection = cfg.slice(cfg.indexOf("## Ingest spool (durable buffer)"));
  ok(/ingest node/i.test(spoolSection.slice(0, 1200)) && /same default/i.test(spoolSection.slice(0, 1500)),
    "docs/CONFIGURATION.md's Ingest spool section says the ingest-node forward path follows the same default");
}

console.log("\n═══════════════════════════════════════════════════");
console.log(`  Forward spool production-default gate: ${passed} passed, ${failed} failed`);
console.log("═══════════════════════════════════════════════════\n");

if (failed > 0) {
  console.log("❌ A production ingest node can still run without the spool the docs promise it has.");
  process.exit(1);
}
console.log("✅ The forward spool is on by default in production, off with an explicit \"false\", and the rule matches the batch writer's.");
process.exit(0);
