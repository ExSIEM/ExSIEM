/**
 * The cloud-rule seeder was the only out-of-box seeder without an advisory lock,
 * and duplicate detection rules are duplicate ALERTS.
 *
 * Three siblings each take a dedicated lock before seeding — outOfBoxRules
 * (15204669), outOfBoxAgentRules (15204670), outOfBoxPlaybooks (15204671).
 * `seedCloudDetectionRules` took none.
 *
 * Its dedup is a read-then-insert: SELECT the sigmaIds this tenant already has,
 * insert the difference. Two workers running that concurrently both read before
 * either commits, both compute the same "missing" set, and both insert it.
 * `onConflictDoNothing()` cannot save it: `correlation_rules` has exactly ONE
 * unique index — the primary key on `id` — and every row is built with a fresh
 * `randomUUID()`, so the conflict target can never collide. The clause is
 * decorative.
 *
 * `routes.ts` fans this out across every tenant at boot on EVERY worker, so an
 * N-worker cluster duplicates all 50 cloud rules per tenant. One
 * "S3 Bucket Made Public" event then raises N identical offenses, during exactly
 * the cloud-compromise scenario the rule exists to catch. A live database
 * carried 28 copies of single rules and 21,778 excess rows this way.
 *
 * The measurement below runs the REAL seeder concurrently against a REAL
 * PostgreSQL and counts rows. A structural assertion that "a lock exists" would
 * pass on a lock that guards nothing.
 *
 * Run:  DATABASE_URL=... npx tsx tests/cloud-rule-seed-concurrency.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";

import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const here = dirname(fileURLToPath(import.meta.url));

async function main() {
  console.log("\n=== every out-of-box seeder takes a lock, and they are distinct ===");
  const SEEDERS: Array<[string, string]> = [
    ["server/outOfBoxRules.ts", "15204669"],
    ["server/outOfBoxAgentRules.ts", "15204670"],
    ["server/outOfBoxPlaybooks.ts", "15204671"],
    ["server/cloudDetectionRules.ts", "15204672"],
  ];
  const ids = new Set<string>();
  for (const [file, id] of SEEDERS) {
    const src = readFileSync(join(here, "..", file), "utf8");
    ok(new RegExp(`pg_try_advisory_lock\\(\\$1\\) AS ok", \\[${id}\\]`).test(src),
      `${file} takes advisory lock ${id} before seeding`);
    ok(new RegExp(`pg_advisory_unlock\\(\\$1\\)", \\[${id}\\]`).test(src),
      `…and releases the SAME id — a mismatched pair leaves the lock held and every later seed skips forever`);
    ids.add(id);
  }
  ok(ids.size === SEEDERS.length,
    `all four lock ids are distinct (${ids.size} of ${SEEDERS.length}) — sharing one id would make two unrelated seeders block each other, and the loser SKIPS rather than waits, so its content would silently never seed`);

  const cdr = readFileSync(join(here, "..", "server", "cloudDetectionRules.ts"), "utf8");
  const cdrCode = cdr.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
  ok(/_lockClient\.release\(\)/.test(cdrCode) && /finally \{/.test(cdrCode),
    "the pinned client is released in a finally — a session-level lock binds to its CONNECTION, so leaking the client leaks the lock");

  console.log("\n=== the existence query may not fail open ===");
  ok(!/\)\s*\.catch\(\(\) => \[\]\)/.test(cdrCode),
    "the dedup SELECT no longer swallows its error into an empty array — an empty result MEANS 'this tenant has none of these rules', so swallowing a failure asserts the opposite of what is known and re-inserts all 50");

  // ── The oracle: run the real seeder concurrently against a real database ──
  const LIVE = process.env.DATABASE_URL && !process.env.DATABASE_URL.includes("localhost:5432/t");
  if (!LIVE) {
    console.log("\n=== live concurrency check: SKIPPED (no real DATABASE_URL) ===");
  } else {
    console.log("\n=== live DB: N concurrent seeders produce ONE copy of each rule ===");
    const { db } = await import("../server/db.ts");
    const { sql } = await import("drizzle-orm");
    const { seedCloudDetectionRules } = await import("../server/cloudDetectionRules.ts");
    const T = "cloud-seed-concurrency-tenant";
    try {
      await db.execute(sql`DELETE FROM correlation_rules WHERE tenant_id = ${T}`);
      await db.execute(sql`DELETE FROM tenants WHERE id = ${T}`);
      await db.execute(sql`INSERT INTO tenants (id,name,contact_email) VALUES (${T},'Cloud Seed','c@local')`);

      const count = async (): Promise<number> => {
        const r: any = await db.execute(sql`SELECT count(*)::int AS c FROM correlation_rules WHERE tenant_id = ${T}`);
        return Number((r.rows ?? r)[0].c);
      };
      const dupes = async (): Promise<number> => {
        const r: any = await db.execute(sql`
          SELECT count(*)::int AS c FROM (
            SELECT 1 FROM correlation_rules WHERE tenant_id = ${T}
            GROUP BY name HAVING count(*) > 1
          ) d`);
        return Number((r.rows ?? r)[0].c);
      };

      ok(await count() === 0, "the probe tenant starts with no correlation rules");

      // Eight concurrent seeders — the shape of an 8-worker cluster booting.
      const WORKERS = 8;
      const results = await Promise.all(
        Array.from({ length: WORKERS }, () => seedCloudDetectionRules(T).catch((e: any) => ({ inserted: -1, skipped: -1, err: e?.message }))),
      );
      const inserted = results.reduce((n: number, r: any) => n + Math.max(0, r.inserted ?? 0), 0);
      const errored = results.filter((r: any) => r.inserted === -1);
      ok(errored.length === 0,
        `no seeder threw (${errored.length} of ${WORKERS} failed${errored.length ? ": " + (errored[0] as any).err : ""})`);

      const total = await count();
      const dup = await dupes();
      ok(dup === 0,
        `${WORKERS} concurrent seeders produced ZERO duplicate rule names (got ${dup} duplicated name(s)). Unlocked, each worker read before any committed and inserted the same missing set — a live database reached 28 copies of single rules this way`);
      ok(total > 0 && total <= 50,
        `exactly one copy of each cloud rule exists (${total} rows, catalogue is 50) — the lock must not have suppressed the seed entirely, which would be the opposite failure`);
      ok(inserted === total,
        `the seeders' own reported insert total (${inserted}) equals what is in the table (${total}) — a seeder claiming inserts it did not make would hide the duplication rather than prevent it`);

      // Re-running must be a clean no-op, not a second copy.
      const again = await seedCloudDetectionRules(T);
      ok(await count() === total && (again as any).inserted === 0,
        `a second serial run inserts nothing and the row count is unchanged (${total}) — idempotent on the happy path too, not only under contention`);
      ok(await dupes() === 0, "…and still no duplicate names");

      console.log("\n=== an install that ALREADY has duplicates is repaired ===");
      // The lock stops new duplication; it does nothing for installs that
      // already ran unlocked. Simulate one by cloning the seeded rules, then
      // check the next seed collapses them.
      await db.execute(sql`
        INSERT INTO correlation_rules (id, tenant_id, name, description, is_enabled, rule_type,
                                       conditions, rule_logic, time_window_minutes, output_severity,
                                       output_category, alert_title, mitre_tactics, mitre_technique_ids,
                                       created_at, updated_at)
        SELECT gen_random_uuid(), tenant_id, name, description, is_enabled, rule_type,
               conditions, rule_logic, time_window_minutes, output_severity,
               output_category, alert_title, mitre_tactics, mitre_technique_ids,
               now(), now()
        FROM correlation_rules WHERE tenant_id = ${T}`);
      const doubled = await count();
      ok(doubled === total * 2, `seeded a damaged install: ${doubled} rows, two copies of each of ${total}`);
      ok(await dupes() > 0, "…which does read as duplicated");

      await seedCloudDetectionRules(T);
      ok(await count() === total,
        `the next seed collapsed them back to one copy each (${await count()} rows) — an install already carrying duplicates repairs itself rather than staying noisy forever`);
      ok(await dupes() === 0, "…and no duplicate names remain");

      console.log("\n=== a customer-TUNED duplicate is never destroyed ===");
      // The repair keys on 'untouched since creation'. A row a customer edited
      // must survive even when it looks like a duplicate, or the fix silently
      // deletes their work.
      const [keepRow]: any = ((await db.execute(sql`
        SELECT id, rule_logic->>'sigmaId' AS sid FROM correlation_rules
        WHERE tenant_id = ${T} AND rule_logic->>'sigmaId' IS NOT NULL LIMIT 1`)) as any).rows;
      await db.execute(sql`
        INSERT INTO correlation_rules (id, tenant_id, name, description, is_enabled, rule_type,
                                       conditions, rule_logic, time_window_minutes, output_severity,
                                       output_category, alert_title, mitre_tactics, mitre_technique_ids,
                                       created_at, updated_at)
        SELECT gen_random_uuid(), tenant_id, name || ' (tuned)', description, is_enabled, rule_type,
               conditions, rule_logic, time_window_minutes, output_severity,
               output_category, alert_title, mitre_tactics, mitre_technique_ids,
               now() - interval '1 hour', now()
        FROM correlation_rules WHERE id = ${keepRow.id}`);
      const withTuned = await count();
      await seedCloudDetectionRules(T);
      ok(await count() === withTuned,
        `a duplicate whose updated_at is an hour past created_at SURVIVES the collapse (${await count()} rows, unchanged) — the repair removes untouched clones, never a rule someone edited`);

      console.log("\n=== the collapse cannot reach another tenant's rules ===");
      // The repair DELETEs. Its inner SELECT is scoped `WHERE tenant_id = ?`, so
      // the partition is per-tenant by construction — but this is a destructive
      // statement against the table holding every customer's detection content,
      // and "by construction" is exactly the kind of claim that deserves a
      // measurement rather than a reading.
      const T2 = "cloud-seed-neighbour-tenant";
      await db.execute(sql`DELETE FROM correlation_rules WHERE tenant_id = ${T2}`);
      await db.execute(sql`DELETE FROM tenants WHERE id = ${T2}`);
      await db.execute(sql`INSERT INTO tenants (id,name,contact_email) VALUES (${T2},'Neighbour','n@local')`);
      try {
        // Give the neighbour deliberate duplicates of the same shipped rules.
        await db.execute(sql`
          INSERT INTO correlation_rules (id, tenant_id, name, description, is_enabled, rule_type,
                                         conditions, rule_logic, time_window_minutes, output_severity,
                                         output_category, alert_title, mitre_tactics, mitre_technique_ids,
                                         created_at, updated_at)
          SELECT gen_random_uuid(), ${T2}, name, description, is_enabled, rule_type,
                 conditions, rule_logic, time_window_minutes, output_severity,
                 output_category, alert_title, mitre_tactics, mitre_technique_ids,
                 now(), now()
          FROM correlation_rules WHERE tenant_id = ${T}`);
        const nCount = async (): Promise<number> => {
          const r: any = await db.execute(sql`SELECT count(*)::int AS c FROM correlation_rules WHERE tenant_id = ${T2}`);
          return Number((r.rows ?? r)[0].c);
        };
        const before2 = await nCount();
        ok(before2 > 0, `the neighbour tenant holds ${before2} rule(s), duplicates included`);
        await seedCloudDetectionRules(T);   // seed T, NOT the neighbour
        ok(await nCount() === before2,
          `seeding one tenant left the neighbour's ${before2} rows untouched — the collapse is scoped to the tenant being seeded, so it can never withdraw another customer's detection content`);
      } finally {
        await db.execute(sql`DELETE FROM correlation_rules WHERE tenant_id = ${T2}`).catch(() => {});
        await db.execute(sql`DELETE FROM tenants WHERE id = ${T2}`).catch(() => {});
      }
    } finally {
      await db.execute(sql`DELETE FROM correlation_rules WHERE tenant_id = ${T}`).catch(() => {});
      await db.execute(sql`DELETE FROM tenants WHERE id = ${T}`).catch(() => {});
    }
  }

  console.log(`\ncloud-rule-seed-concurrency: ${passed} passed, ${failed} failed`);
  if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
  console.log("One rule, one copy, one alert.");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
