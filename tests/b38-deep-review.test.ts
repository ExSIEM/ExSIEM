/**
 * B38 exhaustive file-by-file review — the five confirmed infra findings and
 * the entrypoint advisory stay closed. These are configuration/script defects,
 * so the assertions read the actual config and script bytes.
 *
 * F01 (P2) — the CI branch ruleset must REQUIRE the security-gate job, or a red
 *   security-gate (authz/SSRF/ReDoS/injection regressions) does not block merge.
 * F02 (P2) — the "Full Production Stack" compose must not default Postgres to
 *   synchronous_commit=off: that acks commits before WAL is durable, losing
 *   already-accepted events on a crash. Async stays available as an explicit
 *   opt-in only.
 * F03 (P3) — production ClickHouse config must not disable drop protection
 *   (max_table/partition_size_to_drop=0), which lets one DROP delete the tier.
 * F04 (P3) — the ART runner must preserve/restore the crontab and refuse host
 *   execution without an explicit acknowledgement.
 * F05 (P4) — the HA benchmark script must consume the documented CH_SERVICE
 *   override instead of hardcoding the service name.
 * Advisory — the standalone deploy entrypoint must fail closed on a migration
 *   error rather than boot against a possibly-unmigrated database.
 *
 * Run: npx tsx tests/b38-deep-review.test.ts
 */
import { readFileSync } from "fs";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, label: string) {
  if (cond) { passed++; console.log(`  ✅ ${label}`); }
  else { failed++; fails.push(label); console.log(`  ❌ ${label}`); }
}
const read = (p: string) => readFileSync(new URL("../" + p, import.meta.url), "utf8");

console.log("=== F01: security-gate is a required status check ===");
{
  const ruleset = JSON.parse(read(".github/rulesets/main-ci-gate.json"));
  const checks = ruleset.rules
    .find((r: any) => r.type === "required_status_checks")
    ?.parameters?.required_status_checks?.map((c: any) => c.context) ?? [];
  ok(checks.includes("security-gate"),
    `security-gate is in required_status_checks (${checks.join(", ")})`);
  // The gate job must still exist in the workflow it references.
  ok(/^\s{2}security-gate:/m.test(read(".github/workflows/ci.yml")),
    "ci.yml still defines the security-gate job the ruleset now requires");
}

console.log("\n=== F02: production Postgres defaults to durable commits ===");
{
  const compose = read("docker-compose.yml");
  ok(!/synchronous_commit=off\b/.test(compose),
    "no unconditional synchronous_commit=off in the production compose");
  ok(/synchronous_commit=\$\{POSTGRES_SYNCHRONOUS_COMMIT:-on\}/.test(compose),
    "synchronous_commit defaults to on, async is an explicit POSTGRES_SYNCHRONOUS_COMMIT opt-in");
}

console.log("\n=== F03: ClickHouse drop protection is enabled ===");
{
  const cfg = read("docker/clickhouse/config.xml");
  const table = /<max_table_size_to_drop>(\d+)<\/max_table_size_to_drop>/.exec(cfg);
  const part  = /<max_partition_size_to_drop>(\d+)<\/max_partition_size_to_drop>/.exec(cfg);
  ok(!!table && Number(table[1]) > 0, `max_table_size_to_drop is a nonzero guard (${table?.[1]})`);
  ok(!!part && Number(part[1]) > 0, `max_partition_size_to_drop is a nonzero guard (${part?.[1]})`);
}

console.log("\n=== F04: ART crontab technique preserves state + guards host runs ===");
{
  const sh = read("art-runner/linux-atomics.sh");
  ok(/ART_ALLOW_HOST_EXECUTION/.test(sh) && /\/\.dockerenv/.test(sh),
    "refuses host execution unless ART_ALLOW_HOST_EXECUTION=yes (container detected via /.dockerenv)");
  ok(/crontab -l >"?\$cron_backup/.test(sh) && /trap restore_crontab RETURN INT TERM/.test(sh),
    "snapshots the crontab and restores it on RETURN/INT/TERM");
  // The old unconditional wipe is gone from the technique.
  const t1053 = sh.slice(sh.indexOf("run_T1053()"), sh.indexOf("run_T1070") >= 0 ? sh.indexOf("run_T1070") : undefined);
  ok(!/^\s*crontab -r 2>\/dev\/null \|\| true\s*$/m.test(t1053) || /restore_crontab/.test(t1053),
    "the technique no longer unconditionally deletes the crontab");
}

console.log("\n=== F05: benchmark script consumes CH_SERVICE ===");
{
  const sh = read("bench/pb-harness/measure.sh");
  ok(/CH_SERVICE="\$\{CH_SERVICE:-clickhouse\}"/.test(sh),
    "CH_SERVICE is defaulted and read");
  ok(/exec -T \$\{CH_SERVICE\}/.test(sh),
    "clickhouse-client runs against ${CH_SERVICE}, not a hardcoded name");
}

console.log("\n=== Advisory: standalone entrypoint fails closed on migration error ===");
{
  const sh = read("deploy/entrypoint.sh");
  ok(!/drizzle-kit push --force 2>\/dev\/null \|\| echo/.test(sh),
    "the migration step no longer swallows failures with `|| echo completed`");
  ok(/node tools\/db-push\.cjs --force/.test(sh),
    "prefers the same applier the supported Compose migrate service uses");
  ok(/exit 1/.test(sh),
    "aborts the boot rather than starting against a possibly-unmigrated database");
}

console.log(`\n=== b38-deep-review: ${passed} passed, ${failed} failed ===`);
if (failed) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
process.exit(0);
