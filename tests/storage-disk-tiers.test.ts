/**
 * IOPS-based disk tiering (server/storageDiskTiers.ts) — designate the physical
 * disks a data node uses for hot/warm/cold tiers, ranked by IOPS, and place daily
 * security_logs partitions on the tier-appropriate PostgreSQL tablespace.
 *
 * Entirely opt-in (STORAGE_DISK_TIERS_ENABLED, default off = strict no-op). The pure
 * ranking/classification, the flag-off no-op behavior, and the DDL input validation
 * are proven behaviorally; the DB-bound wiring is pinned with source invariants.
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://ci:ci@127.0.0.1:5432/ci_novalue";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "test-secret-novalue";
// Ensure the feature reads as OFF in this test (default), so the no-op paths run.
delete process.env.STORAGE_DISK_TIERS_ENABLED;

import { readFileSync } from "fs";
import { promises as fs } from "fs";
import { tmpdir } from "os";
import { join, dirname } from "path";
import { fileURLToPath } from "url";
import { readRouteSource } from "./_route-source";

const __dirname = dirname(fileURLToPath(import.meta.url));
const read = (rel: string) => readFileSync(join(__dirname, "..", rel), "utf8");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const dt: any = await import("../server/storageDiskTiers.ts");

console.log("\n=== IOPS classification bands ===");
{
  ok(dt.classifyIopsClass(200_000) === "nvme", "200k IOPS → nvme");
  ok(dt.classifyIopsClass(50_000) === "nvme", "50k (boundary) → nvme");
  ok(dt.classifyIopsClass(12_000) === "ssd", "12k → ssd");
  ok(dt.classifyIopsClass(5_000) === "ssd", "5k (boundary) → ssd");
  ok(dt.classifyIopsClass(300) === "hdd", "300 → hdd");
  ok(dt.classifyIopsClass(150) === "hdd", "150 (boundary) → hdd");
  ok(dt.classifyIopsClass(80) === "network", "80 → network");
  ok(dt.classifyIopsClass(0) === "network", "0 → network");
  ok(dt.classifyIopsClass(-5) === "network", "negative → network (no crash)");
  ok(dt.classifyIopsClass(NaN) === "network", "NaN → network");
}

console.log("\n=== designate tiers by IOPS (fastest → hot) ===");
{
  const d3 = dt.designateTiersByIops([
    { mountPath: "/mnt/hdd", iops: 200 },
    { mountPath: "/mnt/nvme", iops: 180_000 },
    { mountPath: "/mnt/ssd", iops: 9_000 },
  ]);
  ok(d3.find((x: any) => x.mountPath === "/mnt/nvme").tier === "hot", "fastest (nvme) → hot");
  ok(d3.find((x: any) => x.mountPath === "/mnt/ssd").tier === "warm", "mid (ssd) → warm");
  ok(d3.find((x: any) => x.mountPath === "/mnt/hdd").tier === "cold", "slowest (hdd) → cold");
  ok(d3.find((x: any) => x.mountPath === "/mnt/nvme").iopsClass === "nvme", "class carried through");

  const d1 = dt.designateTiersByIops([{ mountPath: "/only", iops: 100000 }]);
  ok(d1.length === 1 && d1[0].tier === "hot", "single disk → hot only");

  const d4 = dt.designateTiersByIops([
    { mountPath: "/a", iops: 100000 }, { mountPath: "/b", iops: 9000 },
    { mountPath: "/c", iops: 300 }, { mountPath: "/d", iops: 50 },
  ]);
  ok(d4.map((x: any) => x.tier).join(",") === "hot,warm,cold,frozen", "four disks → hot,warm,cold,frozen");

  const d5 = dt.designateTiersByIops([
    { mountPath: "/a", iops: 5 }, { mountPath: "/b", iops: 4 }, { mountPath: "/c", iops: 3 },
    { mountPath: "/d", iops: 2 }, { mountPath: "/e", iops: 1 },
  ]);
  ok(d5[4].tier === "frozen", "surplus disk maps to frozen (nothing dropped)");

  // Tie-break by mountPath for stable ordering.
  const tie = dt.designateTiersByIops([{ mountPath: "/z", iops: 100 }, { mountPath: "/a", iops: 100 }]);
  ok(tie[0].mountPath === "/a", "equal IOPS → stable tie-break by mountPath");
}

console.log("\n=== tablespace naming ===");
{
  ok(dt.tablespaceNameForTier("hot") === "exsiem_hot_ts", "hot tablespace name");
  ok(dt.tablespaceNameForTier("warm") === "exsiem_warm_ts", "warm tablespace name");
}

console.log("\n=== default OFF = strict no-op (no DB touched) ===");
{
  ok(dt.DISK_TIERS_ENABLED === false, "feature flag defaults OFF");
  ok((await dt.hotPartitionTablespaceClause()) === "", "hot partition clause is empty when disabled");
  ok((await dt.getDesignatedDiskForTier("hot")) === null, "getDesignatedDiskForTier → null when disabled");
  const des = await dt.applyDiskDesignation("n1", [{ mountPath: "/x", iops: 1 }]);
  ok(des.designations.length === 0, "applyDiskDesignation is a no-op when disabled");
  const aged = await dt.ageOutHotPartitions();
  ok(aged.moved.length === 0, "ageOutHotPartitions is a no-op when disabled");
  const rel = await dt.relocatePartitionToTier("security_logs_2026_01_01", "warm");
  ok(rel.ok === false && rel.error === "disabled", "relocatePartitionToTier refused when disabled");
}

console.log("\n=== ensureTablespace input validation (rejects before any DDL) ===");
{
  const bad1 = await dt.ensureTablespace("bad name!", "/var/lib/x");
  ok(bad1.ok === false && /invalid tablespace name/.test(bad1.error), "rejects a non-identifier tablespace name");
  const bad2 = await dt.ensureTablespace("exsiem_hot_ts", "relative/path");
  ok(bad2.ok === false && /absolute, normalized/.test(bad2.error), "rejects a non-absolute location");
  const bad3 = await dt.ensureTablespace("exsiem_hot_ts", "/var/lib/../etc");
  ok(bad3.ok === false, "rejects a traversal location");
  // relocatePartitionToTier name validation is also pre-DDL (but gated off here, so
  // the 'disabled' guard returns first — validated separately via source invariant).
}

console.log("\n=== measureDiskIops runs a real bounded probe ===");
{
  const dir = await fs.mkdtemp(join(tmpdir(), "exsiem-iops-"));
  try {
    const iops = await dt.measureDiskIops(dir);
    ok(Number.isFinite(iops) && iops >= 0, `probe returns a finite non-negative IOPS estimate (${iops})`);
    // The probe cleans up after itself.
    const left = (await fs.readdir(dir)).filter(f => f.includes("iops-probe"));
    ok(left.length === 0, "probe removes its temp file");
    ok((await dt.measureDiskIops("/nonexistent/exsiem/mount/xyz")) === 0, "an unwritable mount → 0 (declare IOPS instead), no throw");
  } finally { await fs.rm(dir, { recursive: true, force: true }); }
}

console.log("\n=== source invariants: wiring + flag ===");
{
  const src = read("server/storageDiskTiers.ts");
  ok(/export const DISK_TIERS_ENABLED = process\.env\.STORAGE_DISK_TIERS_ENABLED === "true";/.test(src), "flag reads STORAGE_DISK_TIERS_ENABLED, strict === 'true'");
  ok(/if \(!\/\^security_logs_\\d\{4\}_\\d\{2\}_\\d\{2\}\$\/\.test\(partitionName\)\)/.test(src), "relocatePartitionToTier validates the partition name (no injection)");
  ok(/CREATE TABLESPACE \$\{name\} LOCATION/.test(src), "ensureTablespace uses validated name + resolved location");

  const opt = read("server/dbOptimize.ts");
  ok(/hotPartitionTablespaceClause\(\)/.test(opt), "partition creation appends the hot tablespace clause");
  // createDailyPartition() was generalised to take the table and the clause as
  // parameters (the same DDL now serves every partitioned table), so the pin
  // follows the parameter names rather than the one hard-coded table.
  ok(/PARTITION OF \$\{table\} FOR VALUES FROM \('\$\{start\}'\) TO \('\$\{end\}'\)\$\{tablespaceClause\}/.test(opt) && /createDailyPartition\(table, d, hotClause\)/.test(opt),
    "the hot clause is appended to the partition DDL");
  ok(/ageOutHotPartitions\(\)/.test(opt), "the nightly partition run ages hot partitions down to warm");

  const routes = readRouteSource();
  // Node-wide, affects every tenant sharing the node — requireSuperAdmin, not
  // requireAdmin (a tenant admin has no business re-provisioning shared
  // tablespaces for a node other tenants' data also lives on).
  ok(/app\.post\("\/api\/storage\/disk-tiers\/designate", isAuthenticated, apiLimiter, requireSuperAdmin/.test(routes), "the designate API is superadmin-gated (platform-wide, not tenant-admin)");
  ok(/app\.post\("\/api\/storage\/disk-tiers\/measure", isAuthenticated, apiLimiter, requireSuperAdmin/.test(routes), "the measure API is superadmin-gated (platform-wide, not tenant-admin)");
  ok(/app\.get\("\/api\/storage\/disk-tiers", isAuthenticated, apiLimiter, requireSuperAdmin/.test(routes), "the disk-tiers list API is superadmin-gated (platform-wide, not tenant-admin)");
  ok(/Disk tiering is disabled \(set STORAGE_DISK_TIERS_ENABLED=true\)/.test(routes), "the API 409s when the feature is off");
}

console.log(`\n=== storage-disk-tiers: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ IOPS ranks disks into hot/warm/cold tiers + tablespaces; default-off no-op; validated DDL; real bounded probe.");
process.exit(0);
