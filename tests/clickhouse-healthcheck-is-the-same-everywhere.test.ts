/** ExSIEM — release regression test. */
/**
 * Every compose file that runs ClickHouse probes it the way that works.
 *
 * deploy/docker-compose.yml learned on CI that a wget-only health check of
 * ClickHouse can sit "unhealthy" while the server answers, and that a first
 * boot can outlast a 50-second window; with `condition: service_healthy` the
 * app container then aborts with "dependency failed to start". The fix
 * reached that file only. The root docker-compose.yml — the one the README's
 * Docker quick start and `bash scripts/quickstart.sh try` use — kept the old
 * probe, and the first real run of the Docker trial (docker-trial.yml) failed
 * exactly so: "container exsiem-clickhouse is unhealthy" at 51 seconds.
 *
 * So for each compose file with a clickhouse-server service: the probe asks
 * clickhouse-client first, any HTTP fallback goes to 127.0.0.1 (not
 * localhost), and the start period plus retries give at least three minutes.
 *
 * Run: npx tsx tests/clickhouse-healthcheck-is-the-same-everywhere.test.ts
 */
import { readFileSync, readdirSync, existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (c: unknown, m: string) => {
  if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; fails.push(m); console.log(`  ✗ FAIL: ${m}`); }
};
const secs = (v: string | undefined) => {
  const m = /^(\d+)(s|m)?$/.exec((v ?? "").trim());
  return m ? Number(m[1]) * (m[2] === "m" ? 60 : 1) : 0;
};

const files = [
  ...readdirSync(ROOT).filter((f) => /^docker-compose.*\.ya?ml$/.test(f)),
  ...(existsSync(join(ROOT, "deploy")) ? readdirSync(join(ROOT, "deploy")).filter((f) => /^docker-compose.*\.ya?ml$/.test(f)).map((f) => `deploy/${f}`) : []),
];
let checked = 0;
for (const f of files) {
  const src = readFileSync(join(ROOT, f), "utf8");
  const at = src.indexOf("image: clickhouse/clickhouse-server");
  if (at < 0) continue;
  checked++;
  // The service block: from its image line to the next top-level-indented service key.
  const rest = src.slice(at);
  const end = rest.search(/\n  [A-Za-z0-9_-]+:\s*\n/);
  const block = end > 0 ? rest.slice(0, end) : rest;
  const hc = block.slice(block.indexOf("healthcheck:"));
  const test = /test:\s*(\[.*\])/.exec(hc)?.[1] ?? "";
  const get = (k: string) => new RegExp(`\\n\\s+${k}:\\s*(\\S+)`).exec(hc)?.[1];
  ok(block.includes("healthcheck:") && /clickhouse-client -q 'SELECT 1'/.test(test), `${f}: the probe asks clickhouse-client first`);
  ok(!/localhost/.test(test), `${f}: no HTTP probe of "localhost" (127.0.0.1)`);
  const window = secs(get("start_period")) + Number(get("retries") ?? 0) * secs(get("interval"));
  ok(window >= 180, `${f}: a first boot gets at least three minutes (start_period + retries × interval = ${window}s)`);
}
ok(checked >= 3, `every compose file that runs ClickHouse was checked (${checked}: ${files.join(", ")})`);

console.log(`\n  ClickHouse health check: ${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("\nFAILURES:"); for (const m of fails) console.log(`  - ${m}`); process.exit(1); }
