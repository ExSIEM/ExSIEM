/**
 * An EXISTING install must survive a column being added to `api_keys`.
 *
 * A fresh install gets its schema from `drizzle-kit push`, so it always has
 * every column the Drizzle model names. An install that UPGRADES does not: it
 * has whatever the old schema had, plus whatever `ensureApiKeyColumns()` adds at
 * boot. That function's own docstring states the contract — "so existing installs
 * work without a manual migration" — and every column added to this table over
 * the years is listed in it.
 *
 * 2.1234.0 added `issued_role` (the V89-002 key ceiling) to the Drizzle model, to
 * `shared/schema.ts`, and to `migrations/0023_api_key_issued_role_ceiling.sql` —
 * and not to that function. So Drizzle began selecting a column the upgraded
 * table did not have, and `GET /api/api-keys` answered **500**: the API Keys page
 * was dead for everyone who upgraded. Every gate stayed green because they all
 * run against a freshly-pushed database. The page walk against an older one is
 * what found it.
 *
 * This gate is written for the CLASS, not for `issued_role`. It drops each column
 * the model declares, runs the boot path, and requires the read to work again —
 * so the NEXT column added to `api_keys` without an upgrade path fails here
 * rather than in production.
 *
 * Requires DATABASE_URL. Mutates and restores `api_keys` in the test database.
 *
 * Run: npx tsx tests/api-key-schema-upgrade-path.test.ts
 */
process.env.NODE_ENV ||= "test";
process.env.SESSION_SECRET ||= "api-key-upgrade-gate-secret-at-least-32-chars";
process.env.EXSIEM_OFFLINE ||= "true";
const HAS_DB = !!process.env.DATABASE_URL;
process.env.DATABASE_URL ||= "postgresql://unused:unused@127.0.0.1:1/unused";

let passed = 0, failed = 0, skipped = 0;
const fails: string[] = [];
const ok = (cond: any, msg: string) => {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
};

async function main() {
  if (!HAS_DB) {
    console.log("  ⊘ SKIPPED — no DATABASE_URL; this gate simulates an upgrade against a real table");
    skipped++;
    console.log(`\napi-key-schema-upgrade-path: ${passed} passed, ${failed} failed, ${skipped} skipped`);
    process.exit(0);
  }

  const { db } = await import("../server/db");
  const { sql } = await import("drizzle-orm");
  const { apiKeys } = await import("@shared/schema");
  const { ensureApiKeyColumns } = await import("../server/apiKeyService");

  /** Every column the Drizzle model will name in a SELECT. */
  const modelColumns: string[] = Object.values((apiKeys as any)[Symbol.for("drizzle:Columns")] ?? {})
    .map((c: any) => c.name);
  ok(modelColumns.length > 10, `the model declares ${modelColumns.length} columns`);

  const liveColumns = async (): Promise<string[]> => {
    const r: any = await db.execute(sql`
      SELECT column_name FROM information_schema.columns WHERE table_name = 'api_keys'`);
    return (r.rows ?? r).map((x: any) => x.column_name);
  };

  // ── 1. The boot path is complete for the model as it stands ───────────────
  console.log("\n── 1. Every column the model selects survives the boot path ──");
  await ensureApiKeyColumns();
  const present = new Set(await liveColumns());
  const absent = modelColumns.filter((c) => !present.has(c));
  ok(absent.length === 0,
    `every model column exists after ensureApiKeyColumns()${absent.length ? ` — missing: ${absent.join(", ")}` : ""}`);

  // ── 2. Simulate the upgrade, per column ──────────────────────────────────
  // Dropping a column the ORIGINAL table always had would be meaningless (the
  // base CREATE TABLE restores it, not the boot path), so only the ones the boot
  // path is responsible for are exercised — which is exactly the set that can
  // regress. A column that cannot be dropped (primary key, NOT NULL with no
  // default in a non-empty table) is reported, never silently passed.
  console.log("\n── 2. Dropping each column and running the boot path restores it ──");
  const BASE_COLUMNS = new Set([
    "id", "tenant_id", "user_id", "name", "key_hash", "key_prefix", "scopes",
    "expires_at", "last_used_at", "is_active", "created_at", "revoked_at", "revoked_by",
  ]);
  const upgradeColumns = modelColumns.filter((c) => !BASE_COLUMNS.has(c));
  ok(upgradeColumns.length > 0, `${upgradeColumns.length} column(s) depend on the boot upgrade path`);

  for (const col of upgradeColumns) {
    try {
      await db.execute(sql.raw(`ALTER TABLE api_keys DROP COLUMN IF EXISTS "${col}"`));
    } catch (e: any) {
      ok(false, `${col}: could not be dropped to simulate an upgrade (${e?.message ?? e})`);
      continue;
    }
    await ensureApiKeyColumns();
    const back = new Set(await liveColumns());
    ok(back.has(col), `${col.padEnd(24)} is restored by ensureApiKeyColumns()`);
  }

  // ── 3. The read the page actually makes works afterwards ─────────────────
  // The defect surfaced as a 500 from GET /api/api-keys, so prove the query
  // itself — a full model SELECT — runs. Asserting column presence alone would
  // not have caught a type mismatch.
  console.log("\n── 3. The full model SELECT — what GET /api/api-keys runs — succeeds ──");
  try {
    await db.select().from(apiKeys).limit(1);
    ok(true, "a full-model select against api_keys succeeds");
  } catch (e: any) {
    ok(false, `a full-model select against api_keys threw: ${String(e?.message ?? e).slice(0, 160)}`);
  }

  console.log(`\napi-key-schema-upgrade-path: ${passed} passed, ${failed} failed, ${skipped} skipped`);
  if (failed > 0) {
    console.log("\nFailures:");
    for (const f of fails) console.log("  - " + f);
    process.exit(1);
  }
  console.log("An upgraded install can still read its API keys.");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
