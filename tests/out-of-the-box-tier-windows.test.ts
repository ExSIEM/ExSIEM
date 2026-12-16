/** ExSIEM — release regression test. */
/**
 * Out of the box: hot for 7 days, warm for the next 30, cold after that.
 *
 * The owner's decision, 2026-12-16. The defaults had been 24 hours hot and
 * cold at 7 days, stated separately in four places that had to be kept equal
 * by hand: the tiering engine's fallback, the retention engine's clamp, the
 * policy table's column defaults and the policy seeded at install.
 *
 * Pinned: the numbers; that all four read the one file; and — on a real
 * database — that a tenant with no policy gets them, that an install's old
 * default is adopted ONLY when it is provably untouched, and that the change
 * never moves a log to cold sooner.
 *
 *   npx tsx tests/out-of-the-box-tier-windows.test.ts      (section 3 needs DATABASE_URL)
 */
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(48);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
import { readFileSync } from "node:fs";
import { resolve, dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(root, p), "utf8");
let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ ${m}`); } };

async function main(): Promise<void> {
  const T = await import("../shared/tierDefaults");

  console.log("\n── 1. the windows ──");
  ok(T.DEFAULT_HOT_DAYS === 7 && T.DEFAULT_HOT_RETENTION_HOURS === 168, "hot for 7 days (168 hours)");
  ok(T.DEFAULT_WARM_PERIOD_DAYS === 30, "warm for the next 30 days");
  ok(T.DEFAULT_WARM_RETENTION_DAYS === 37, "so a log leaves PostgreSQL for cold at 37 days of age — the policy column is an age, not the length of the warm period");
  ok(T.DEFAULT_WARM_RETENTION_DAYS === T.DEFAULT_HOT_DAYS + T.DEFAULT_WARM_PERIOD_DAYS, "…and that age is the two windows added, not a third number");

  console.log("\n── 2. every place that states a default reads the one file ──");
  const engine = read("server/storageTieringEngine.ts");
  ok(/hotRetentionHours: DEFAULT_HOT_RETENTION_HOURS,\n\s*warmRetentionDays: DEFAULT_WARM_RETENTION_DAYS,/.test(engine), "the tiering engine's fallback");
  ok(/warmDays: posDays\(policy\?\.warmRetentionDays, DEFAULT_WARM_RETENTION_DAYS\)/.test(read("server/retentionEngine.ts")), "the retention engine's clamp (it must never delete a row the tiering engine has not yet archived)");
  const schema = read("shared/schema.ts");
  ok(/integer\("hot_retention_hours"\)\.default\(DEFAULT_HOT_RETENTION_HOURS\)/.test(schema) && /integer\("warm_retention_days"\)\.default\(DEFAULT_WARM_RETENTION_DAYS\)/.test(schema), "the policy table's column defaults");
  const seed = read("server/seedDefaultPolicies.ts");
  ok(/\$\{DEFAULT_HOT_RETENTION_HOURS\}, \$\{DEFAULT_WARM_RETENTION_DAYS\}, 180, 0,/.test(seed), "the policy seeded at install");
  for (const [f, src] of [["storageTieringEngine.ts", engine], ["seedDefaultPolicies.ts", seed], ["retentionEngine.ts", read("server/retentionEngine.ts")]] as const) {
    const code = src.replace(/\/\*[\s\S]*?\*\/|\/\/[^\n]*/g, "");
    ok(!/hotRetentionHours:\s*24\b|warmRetentionDays:\s*7\b|warmRetentionDays,\s*7\)|\b24, 7, 180\b/.test(code), `${f} states no window as a bare number`);
  }
  ok(/hot: `\$\{DEFAULT_HOT_DAYS\} days/.test(read("server/routes/featureRoutes.ts")) && !/rawPayload stripped/.test(read("server/routes/featureRoutes.ts")), "the tier description the API returns is built from them (and no longer says the raw line is stripped — it is kept)");
  ok(/hot for 7 days, warm for the next 30, and cold after that/.test(read("README.md")), "README states the windows");

  console.log("\n── 3. on a real database ──");
  if (!process.env.DATABASE_URL) {
    ok(false, "DATABASE_URL is set (this section reads and writes the default policy row; without a database nothing here was checked)");
  } else {
    const { db, pool } = await import("../server/db");
    const { sql } = await import("drizzle-orm");
    const { getTierConfig } = await import("../server/storageTieringEngine");
    const { adoptNewTierDefaults } = await import("../server/seedDefaultPolicies");
    const ID = "default-retention-policy";
    const rowsOf = (r: any) => (Array.isArray(r) ? r : r.rows) as any[];
    const cfg = await getTierConfig(`no-such-tenant-${process.pid}`, undefined, undefined);
    ok(cfg.hotRetentionHours === 168 && cfg.warmRetentionDays === 37, `a tenant with no policy at all is tiered at the defaults  [hot ${cfg.hotRetentionHours} h, cold at ${cfg.warmRetentionDays} d]`);
    const col = rowsOf(await db.execute(sql`SELECT column_name, column_default FROM information_schema.columns WHERE table_name = 'retention_policies' AND column_name IN ('hot_retention_hours','warm_retention_days')`));
    console.log(`  - column defaults in this database: ${col.map((c) => `${c.column_name}=${c.column_default}`).join(", ")} (set by db:push from the schema)`);

    // The default row is put through four states and then restored exactly.
    const saved = rowsOf(await db.execute(sql`SELECT * FROM retention_policies WHERE id = ${ID}`))[0] ?? null;
    const put = async (hot: number, warm: number, o: { edited?: boolean; by?: string; logDays?: number } = {}) => {
      await db.execute(sql`DELETE FROM retention_policies WHERE id = ${ID}`);
      await db.execute(sql`INSERT INTO retention_policies (id, name, is_default, tenant_id, log_retention_days, hot_retention_hours, warm_retention_days, cold_retention_days, created_by, created_at, updated_at)
        VALUES (${ID}, 'Default Retention Policy', true, NULL, ${o.logDays ?? 90}, ${hot}, ${warm}, 180, ${o.by ?? "system"}, now() - interval '30 days', now() - ${o.edited ? sql`interval '1 day'` : sql`interval '30 days'`})`);
    };
    const now = async () => rowsOf(await db.execute(sql`SELECT hot_retention_hours AS hot, warm_retention_days AS warm FROM retention_policies WHERE id = ${ID}`))[0];
    try {
      await put(24, 7);
      ok((await adoptNewTierDefaults()) === true && (await now()).hot === 168 && (await now()).warm === 37, "an install's default policy, still exactly as it was seeded and never edited, takes the new windows");
      ok((await adoptNewTierDefaults()) === false, "…once; a second start changes nothing");
      await put(24, 7, { edited: true });
      ok((await adoptNewTierDefaults()) === false && (await now()).hot === 24 && (await now()).warm === 7, "a default policy someone has edited is left alone, even if it still says 24 h / 7 d");
      await put(48, 7);
      ok((await adoptNewTierDefaults()) === false && (await now()).hot === 48, "one whose numbers are not the old defaults is left alone");
      await put(24, 7, { by: "admin@example.test" });
      ok((await adoptNewTierDefaults()) === false && (await now()).warm === 7, "one the install did not write is left alone");
      await put(24, 7, { logDays: 30 });
      ok((await adoptNewTierDefaults()) === false && (await now()).warm === 7, "one whose log retention is shorter than 37 days is left alone (the API refuses that combination; the upgrade does not create it)");
      await put(24, 7);
      await adoptNewTierDefaults();
      const adopted = await getTierConfig(`no-such-tenant-${process.pid}`, rowsOf(await db.execute(sql`SELECT hot_retention_hours AS "hotRetentionHours", warm_retention_days AS "warmRetentionDays", cold_retention_days AS "coldRetentionDays" FROM retention_policies WHERE id = ${ID}`))[0], undefined);
      ok(adopted.hotRetentionHours >= 24 && adopted.warmRetentionDays >= 7, "the adopted windows are both LONGER than the old ones: no log is moved to cold sooner than before");
    } finally {
      await db.execute(sql`DELETE FROM retention_policies WHERE id = ${ID}`);
      if (saved) {
        const cols = Object.keys(saved);
        await pool.query(`INSERT INTO retention_policies (${cols.map((c) => `"${c}"`).join(",")}) VALUES (${cols.map((_, i) => `$${i + 1}`).join(",")})`, cols.map((c) => saved[c]));
      }
    }
    const back = rowsOf(await db.execute(sql`SELECT hot_retention_hours AS hot FROM retention_policies WHERE id = ${ID}`))[0] ?? null;
    ok((saved === null) === (back === null) && (saved === null || back.hot === saved.hot_retention_hours), "this database's own default policy is back exactly as it was");
  }

  console.log(`\n${failed === 0 ? "✅" : "❌"} out-of-the-box tier windows: ${passed} passed, ${failed} failed`);
  process.exit(failed === 0 ? 0 : 1);
}
main().catch((e) => { console.error(e); process.exit(1); });
