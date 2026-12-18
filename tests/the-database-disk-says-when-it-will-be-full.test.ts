/** ExSIEM — release regression test. */
/**
 * The database's disk says when it will be full.
 *
 * The capacity history measured how fast the database grows and nothing set
 * that against the disk it grows on; "Disk space" in System Health measures
 * the install directory's disk, now. A full PostgreSQL disk stops every write.
 *
 * Pinned: the arithmetic and thresholds; that a disk on another host is never
 * reported as seen; that the disk is found for real (statfs on a real path,
 * `data_directory` from a real PostgreSQL); and the wiring.
 *
 *   npx tsx tests/the-database-disk-says-when-it-will-be-full.test.ts   (section 3 needs DATABASE_URL)
 */
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(48);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
import { readFileSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { resolve, dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(root, p), "utf8");
let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ ${m}`); } };

async function main(): Promise<void> {
  const D = await import("../server/dbDiskForecast");
  const GB = 1024;
  const disk = (freeGb: number, totalGb = 500) => ({ found: true as const, disk: { path: "/var/lib/postgresql", freeMb: freeGb * GB, totalMb: totalGb * GB, how: "data_directory" as const } });
  const grow = (gbPerDay: number | null, haveDays = 14, dbGb = 200) => ({ perDayMb: gbPerDay === null ? null : gbPerDay * GB, haveDays, dbMb: dbGb * GB });

  console.log("\n── 1. the forecast ──");
  {
    const f = D.dbDiskForecast(disk(100), grow(2));
    ok(f.status === "ok" && Math.round(f.daysToFull!) === 50 && /full in about 7 weeks/.test(f.message), `100 GB free, growing 2 GB a day: 50 days, said as about 7 weeks  [${f.message.slice(-40)}]`);
    const w = D.dbDiskForecast(disk(40), grow(2));
    ok(w.status === "warning" && /will be full in about 20 days/.test(w.title) && /shorter warm window/.test(w.message), "20 days left: a warning, with the two things that can be done");
    const c = D.dbDiskForecast(disk(60), grow(10));
    ok(c.status === "critical" && /about 6 days/.test(c.title) && /stops accepting writes/.test(c.message), "6 days left: critical, and it says what happens when the disk fills");
    ok(D.dbDiskForecast(disk(60), grow(2)).status === "ok" && D.dbDiskForecast(disk(59.9), grow(2)).status === "warning", "the warning starts under 30 days");
    ok(D.dbDiskForecast(disk(14, 100), grow(2)).status === "warning" && D.dbDiskForecast(disk(13.9, 100), grow(2)).status === "critical", "…and critical under 7");
  }
  {
    const flat = D.dbDiskForecast(disk(100), grow(0));
    ok(flat.status === "ok" && flat.daysToFull === null && /has not grown measurably/.test(flat.message), "a database that is not growing has no date to give, and says so");
    const young = D.dbDiskForecast(disk(100), grow(null, 3));
    ok(young.status === "ok" && /needs a week of growth history; this server has 3 days/.test(young.message), "under a week of history: the free space, and that a forecast needs a week — not a made-up date");
    const full = D.dbDiskForecast(disk(10, 500), grow(0));
    ok(full.status === "critical" && /almost full/.test(full.title), "2% free is critical even when the database is not growing");
    ok(D.dbDiskForecast(disk(0.5, 4), grow(null, 1)).status === "critical", "under 1 GB free is critical with no history at all");
  }
  {
    const f = D.dbDiskForecast({ found: false, why: "PostgreSQL is on another host, so its disk cannot be seen from here" }, grow(5));
    ok(f.status === "not_verified" && f.daysToFull === null && /on another host/.test(f.message), "a disk that cannot be seen is reported as not seen — never as fine");
  }

  console.log("\n── 2. finding the disk ──");
  ok(D.databaseIsLocal("postgresql://u:p@localhost:5432/db") === true && D.databaseIsLocal("postgresql://u:p@127.0.0.1/db") === true && D.databaseIsLocal("postgresql://u:p@[::1]:5432/db") === true, "localhost, 127.0.0.1 and ::1 are this host");
  ok(D.databaseIsLocal("postgresql://u:p@/db?host=/var/run/postgresql") === true, "a unix socket is this host");
  ok(D.databaseIsLocal("postgresql://u:p@db.internal:5432/db") === false && D.databaseIsLocal("postgresql://u:p@10.0.0.7/db") === false, "any other host is not");
  ok(D.databaseIsLocal(undefined) === null && D.databaseIsLocal("not a url") === null, "an unreadable connection string decides nothing");
  const real = mkdtempSync(join(tmpdir(), "exsiem-dbdisk-"));
  try {
    const remote = await D.findDbDisk({ databaseUrl: "postgresql://u:p@db.internal/db", env: {}, dataDirectory: async () => real, usualDirs: [real] });
    ok(remote.found === false && /another host/.test((remote as any).why), "a remote database: not looked for on this host at all, even where a matching path exists here");
    const viaSetting = await D.findDbDisk({ databaseUrl: "postgresql://u:p@localhost/db", env: {}, dataDirectory: async () => real, usualDirs: [] });
    ok(viaSetting.found && viaSetting.disk.how === "data_directory" && viaSetting.disk.totalMb > 0 && viaSetting.disk.freeMb <= viaSetting.disk.totalMb, `a local database: the disk under data_directory is measured for real  [${viaSetting.found ? Math.round(viaSetting.disk.freeMb / 1024) + " GB free" : ""}]`);
    const denied = await D.findDbDisk({ databaseUrl: "postgresql://u:p@localhost/db", env: {}, dataDirectory: async () => { throw new Error("permission denied"); }, usualDirs: ["/no/such/dir", real] });
    ok(denied.found && denied.disk.how === "usual location" && denied.disk.path === real, "a role that may not read data_directory: the usual locations are tried");
    const lost = await D.findDbDisk({ databaseUrl: "postgresql://u:p@localhost/db", env: {}, dataDirectory: async () => null, usualDirs: ["/no/such/dir"] });
    ok(lost.found === false && /set DB_DISK_PATH/.test((lost as any).why), "nowhere to be found: it says to set DB_DISK_PATH");
    const named = await D.findDbDisk({ databaseUrl: "postgresql://u:p@db.internal/db", env: { DB_DISK_PATH: real } });
    ok(named.found && named.disk.how === "DB_DISK_PATH", "DB_DISK_PATH is used as given, for a remote database whose volume is mounted here too");
    const wrong = await D.findDbDisk({ databaseUrl: "postgresql://u:p@localhost/db", env: { DB_DISK_PATH: "/no/such/dir" }, dataDirectory: async () => real });
    ok(wrong.found === false && /DB_DISK_PATH=\/no\/such\/dir cannot be read/.test((wrong as any).why), "a DB_DISK_PATH that cannot be read is an error to report, not a reason to guess another disk");
  } finally { rmSync(real, { recursive: true, force: true }); }

  console.log("\n── 3. against a real PostgreSQL ──");
  if (!process.env.DATABASE_URL) {
    ok(false, "DATABASE_URL is set (this section asks a real database where it keeps its data)");
  } else {
    const f = await D.readDbDiskForecast();
    const local = D.databaseIsLocal(process.env.DATABASE_URL);
    console.log(`  - ${f.status}: ${f.message}`);
    ok(["ok", "warning", "critical", "not_verified"].includes(f.status) && f.message.length > 40, "the live forecast is produced without error");
    ok(local !== true || f.path !== null || /could not be found/.test(f.message), `a database on this host has its disk found, or the check says exactly why not  [${f.path ?? "not found"}]`);
    ok(local !== false || (f.status === "not_verified" && f.path === null) || !!process.env.DB_DISK_PATH, "a database on another host is reported as not seen");
  }

  console.log("\n── 4. wiring and documents ──");
  const mon = read("server/maintenanceMonitor.ts");
  ok(/key: "database_disk"/.test(mon) && /readDbDiskForecast\(\)/.test(mon), "System Health has the check");
  ok(/status: "unknown", title: "Database disk check failed"/.test(mon), "…and a probe that throws reports unknown, not ok");
  for (const [doc, re] of [[".env.example", /^# DB_DISK_PATH=/m], ["docs/CONFIGURATION.md", /\| `DB_DISK_PATH` \|/], ["README.md", /DB_DISK_PATH/]] as const) ok(re.test(read(doc)), `${doc} names DB_DISK_PATH`);

  console.log(`\n${failed === 0 ? "✅" : "❌"} the database's disk says when it will be full: ${passed} passed, ${failed} failed`);
  process.exit(failed === 0 ? 0 : 1);
}
main().catch((e) => { console.error(e); process.exit(1); });
