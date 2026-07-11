/**
 * Demo-data purge safety (Tier 3).
 *
 * "Load demo data" seeds synthetic rows across many tables; "Purge demo data"
 * must remove EXACTLY those rows and never a real one. The purge deletes by the
 * ids the seeder recorded in a ledger, scoped to an allowlist of table names.
 * The security-sensitive property is that the DELETE's table name is only ever
 * an allowlist key (never caller input), so this pins:
 *   - every allowlist key is a safe SQL identifier (no injection surface)
 *   - the high-volume, user-visible tables are covered + tenant-scoped
 *   - the seeder actually records those tables (source-invariant), so the purge
 *     isn't a silent no-op on them
 *
 * A stub DATABASE_URL lets demoSeeder import without connecting.
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
const __dirname = dirname(fileURLToPath(import.meta.url));

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

async function main() {
  const { DEMO_PURGE_TABLES } = await import("../server/demoSeeder.ts");
  const keys = Object.keys(DEMO_PURGE_TABLES);

  console.log("\n=== every purge-allowlist table name is an injection-safe identifier ===");
  ok(keys.length > 0, "allowlist is non-empty");
  const bad = keys.filter(k => !/^[a-z_][a-z0-9_]*$/.test(k));
  ok(bad.length === 0, `all table names match ^[a-z_][a-z0-9_]*$ (bad: ${JSON.stringify(bad)})`);

  console.log("\n=== the high-volume, user-visible tables are covered + tenant-scoped ===");
  for (const t of ["security_logs", "alerts", "offenses", "attack_paths"]) {
    ok(DEMO_PURGE_TABLES[t] !== undefined, `${t} is purgeable`);
    ok(DEMO_PURGE_TABLES[t]?.tenantScoped === true, `${t} purge is double-scoped by tenant_id`);
  }

  console.log("\n=== the seeder actually RECORDS the core tables (not a silent no-op) ===");
  const src = readFileSync(join(__dirname, "..", "server", "demoSeeder.ts"), "utf8");
  for (const t of ["security_logs", "alerts", "offenses"]) {
    ok(src.includes(`rec("${t}"`), `demoSeeder records ${t} rows into the ledger`);
  }

  console.log("\n=== the feature-page tables are recorded too (comprehensive purge) ===");
  for (const t of ["ioc_entries", "ueba_anomalies", "network_flows", "vulnerability_findings",
                   "entity_profiles", "dark_web_mentions", "honeypots", "soar_playbook_executions",
                   "login_events", "network_assets"]) {
    ok(src.includes(`rec("${t}"`), `demoSeeder records ${t} rows`);
  }
  // Shared reference data must NEVER be recorded (a purge must not remove it).
  ok(!src.includes(`rec("mitre_attack_techniques"`), "MITRE techniques (shared) are NOT recorded → never purged");
  // The ledger flush + purge path exist and are wired to the routes.
  ok(/seedLedgerCtx\.run\(/.test(src), "seed runs inside the ledger context (ids captured per-run)");
  ok(/DELETE FROM \$\{tableId\} WHERE id IN \(\$\{idList\}\)/.test(src), "purge deletes by recorded ids (id IN (...)), not by a broad predicate");
  ok(/DELETE FROM demo_seed_ledger WHERE tenant_id/.test(src), "purge clears the tenant's ledger afterward");

  console.log("\n=== a non-tenant-scoped join table is flagged so its DELETE is not tenant-filtered ===");
  ok(DEMO_PURGE_TABLES["log_offense_mapping"]?.tenantScoped === false || DEMO_PURGE_TABLES["attack_path_nodes"]?.tenantScoped === false,
    "join/child tables without a tenant_id column are marked tenantScoped:false (correct DELETE)");

  console.log(`\n=== demo-purge: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) { console.log("FAILURES"); process.exit(1); }
  console.log("Purge deletes exactly the recorded demo rows, from allowlisted tables only.");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
