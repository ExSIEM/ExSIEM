import { requireDisposableDatabase } from "./_destructive-guard";
/**
 * The artifact retention purge must honour legal hold and the auto-delete opt-in.
 *
 * `offense_artifacts` holds forensic EVIDENCE — the attacker IPs, domains, URLs,
 * file hashes and email addresses attached to each offense. `enforceArtifactRetention`
 * (hourly, from `startArtifactLifecycle`) deleted from that table with **no tenant
 * lookup of any kind**: no `legalHold` gate, no `autoDelete` gate, no tenant filter.
 *
 * Every sibling destructive job gates on exactly those two flags —
 * `retentionEngine.ts` ("retention purge SKIPPED — complianceMode legal-hold/WORM
 * active", then `if (!ret.autoDelete) continue`) and
 * `storageTieringEngine.shouldPurgeFrozen(autoDelete === true && legalHold !== true)`.
 *
 * So a tenant placed under litigation hold saw the platform log "purge SKIPPED,
 * data retained" from two engines while a third destroyed that tenant's evidence
 * in the same hour — silently (the only output was an aggregate count with no
 * tenant attribution and, unlike retentionEngine, no `retention_purge_executed`
 * audit event). Artifacts auto-extracted at offense creation are stamped
 * `retentionDays: 90`, so destruction began 90 days in and repeated hourly for
 * the life of the hold.
 *
 * `purgeAllowedForPolicy` / `purgeableTenantIds` now put that decision in ONE
 * place, and every DELETE is scoped to the eligible tenant set.
 *
 * Also pinned here (same function, same cycle):
 *   - the purge DRAINS instead of deleting one 1000-row batch per hour, which
 *     could never keep up with the 60s stitching cycle, so the expiry queue grew
 *     monotonically and the retention window was never actually enforced;
 *   - the `artifact_count` refresh is scoped to the offenses that actually lost
 *     an artifact, instead of rewriting every offense row with artifact_count > 0
 *     across ALL tenants, hourly, with a correlated subquery per row.
 *
 * Requires DATABASE_URL (real Postgres). Run:
 *   DATABASE_URL=... npx tsx tests/artifact-retention-legalhold-gate.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
import { requireLiveDb } from "./_require-live-db";

process.env.SESSION_SECRET = process.env.SESSION_SECRET || "K7x2mNp9vRt4wZs6yBc8dFg1hJl3nQ5aE0uY";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "b".repeat(64);
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

const __dirname = dirname(fileURLToPath(import.meta.url));

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

// ── Pure gate (no DB) ────────────────────────────────────────────────────────
const { purgeAllowedForPolicy } = await import("../server/retentionEngine");

console.log("\n=== purgeAllowedForPolicy: auto-delete opt-in AND no hold ===");
ok(purgeAllowedForPolicy({ autoDeleteEnabled: true }) === true,
  "auto-delete on, no compliance mode → purge allowed");
ok(purgeAllowedForPolicy({ autoDeleteEnabled: false }) === false,
  "auto-delete OFF → purge refused (the operator's explicit setting)");
ok(purgeAllowedForPolicy(undefined) === false,
  "no policy at all → purge refused (auto_delete_enabled defaults false)");
ok(purgeAllowedForPolicy(null) === false, "null policy → purge refused");
for (const cm of ["legal_hold", "legal-hold", "LEGAL_HOLD", " Legal-Hold ", "worm", "WORM", "hold"]) {
  ok(purgeAllowedForPolicy({ autoDeleteEnabled: true, complianceMode: cm }) === false,
    `auto-delete on but complianceMode="${cm}" → purge refused (the hold wins)`);
}
ok(purgeAllowedForPolicy({ autoDeleteEnabled: true, complianceMode: "standard" }) === true,
  'complianceMode="standard" is not a hold → purge allowed');
ok(purgeAllowedForPolicy({ autoDeleteEnabled: true, complianceMode: "" }) === true,
  "empty complianceMode is not a hold → purge allowed");

// ── Source invariants ────────────────────────────────────────────────────────
console.log("\n=== source: every artifact DELETE is tenant-scoped and drains ===");
const al = readFileSync(join(__dirname, "..", "server", "artifactLifecycle.ts"), "utf8");
const fn = al.slice(al.indexOf("async function enforceArtifactRetention"), al.indexOf("// ── Combined Cycle"));
ok(fn.length > 500, "located enforceArtifactRetention");
ok(/const allowedTenants = await purgeableTenantIds\(\);/.test(fn),
  "the eligible tenant set is resolved from the shared gate");
const deletes = fn.match(/DELETE FROM offense_artifacts[\s\S]*?RETURNING offense_id/g) || [];
ok(deletes.length === 2, `both purge paths present (found ${deletes.length})`);
ok(deletes.every((d) => /\$\{tenantIn\("tenant_id"\)\}/.test(d)),
  "EVERY artifact DELETE is scoped to the purge-eligible tenants");
ok(/if \(allowedTenants\.length === 0\)/.test(fn),
  "with no eligible tenant the purge is skipped outright (never an unscoped delete)");
ok(/ARTIFACT_PURGE_MAX_BATCHES/.test(fn) && /if \(n < ARTIFACT_PURGE_BATCH\) return;/.test(fn),
  "the purge drains in a bounded loop rather than one batch per cycle");
ok(/hit the \$\{ARTIFACT_PURGE_MAX_BATCHES\}-batch per-cycle ceiling/.test(fn),
  "hitting the per-cycle ceiling is logged, not silently truncated");
ok(/WHERE o\.id IN \(SELECT value FROM json_array_elements_text\(\$\{JSON\.stringify\(chunk\)\}::json\)\)/.test(fn) && !/WHERE o\.artifact_count > 0/.test(fn),
  "artifact_count is refreshed only for offenses that lost an artifact, not every offense in every tenant");
ok(/purge SKIPPED/.test(fn), "a skipped tenant is reported, not silent");

// The expiry STAMP is non-destructive and must stay unconditional.
ok(/SET expires_at = created_at/.test(fn) && fn.indexOf("SET expires_at = created_at") < fn.indexOf("if (allowedTenants.length === 0)"),
  "stamping expires_at (non-destructive) still runs for every tenant");

// ── Behavioural: real Postgres ───────────────────────────────────────────────
// Gated through requireLiveDb rather than a bare DATABASE_URL check: CI has a
// database, so a missing one there is a broken job, not a reason to report a
// pass for a live exercise that never ran. The previous form ended the run
// with `process.exit(failed > 0 ? 1 : 0)`, which tests/db-gates-fail-closed
// could not see — it looked only for a literal exit(0).
if (!requireLiveDb("the legal-hold retention exercise")) {
  console.log(`\n${passed} passed, ${failed} failed`);
  process.exit(failed > 0 ? 1 : 0);
}

const { db } = await import("../server/db");
const { sql } = await import("drizzle-orm");

console.log("\n=== live DB: a tenant under legal hold keeps its evidence ===");

// DESTRUCTIVE — opt-in only.
//
// This test replaces `tenants`, `offenses`, `retention_policies` and
// `offense_artifacts` with minimal stubs. The stubs MUST carry those exact
// names, because the code under test (artifactLifecycle) queries them
// unqualified — so they cannot be namespaced into a private schema, and this
// test can only run against a DISPOSABLE database.
//
// Unguarded, it permanently destroyed whatever database DATABASE_URL pointed
// at: `tenants` was left with 2 of its 12 columns, every later test in the same
// run died with `column "..." does not exist`, and the developer's own DB was
// wrecked. (Observed: 48 of 459 files failing in a serial run, all downstream of
// this one statement.) Require an explicit opt-in instead.
requireDisposableDatabase("artifact-retention-legalhold-gate", "offense_artifacts, offenses, retention_policies, tenants");

// Reproducible from any starting state: these are the only tables this test uses.
await db.execute(sql`DROP TABLE IF EXISTS offense_artifacts, offenses, retention_policies, tenants CASCADE`);
await db.execute(sql`
  CREATE TABLE IF NOT EXISTS tenants (id varchar PRIMARY KEY, name text)
`);
await db.execute(sql`
  CREATE TABLE IF NOT EXISTS retention_policies (
    id varchar PRIMARY KEY DEFAULT gen_random_uuid()::text,
    name text, description text,
    is_default boolean DEFAULT false,
    tenant_id varchar,
    ioc_retention_days integer, offense_retention_days integer, log_retention_days integer,
    hot_retention_hours integer, warm_retention_days integer, cold_retention_days integer,
    frozen_retention_days integer, alert_retention_days integer, report_retention_days integer,
    ai_insight_retention_days integer,
    auto_delete_enabled boolean DEFAULT false,
    compliance_mode text,
    created_at timestamp DEFAULT now(), updated_at timestamp DEFAULT now(), created_by varchar
  )
`);
await db.execute(sql`
  CREATE TABLE IF NOT EXISTS offenses (id varchar PRIMARY KEY, tenant_id varchar, artifact_count integer DEFAULT 0)
`);
await db.execute(sql`
  CREATE TABLE IF NOT EXISTS offense_artifacts (
    id varchar PRIMARY KEY DEFAULT gen_random_uuid()::text,
    offense_id varchar,
    tenant_id varchar,
    artifact_type text, value text, source text,
    retention_days integer DEFAULT 365,
    expires_at timestamp,
    relevance_score real DEFAULT 100,
    last_relevance_update timestamp DEFAULT now(),
    linked_offense_count integer DEFAULT 1,
    is_malicious boolean DEFAULT false,
    last_seen timestamp DEFAULT now(),
    created_at timestamp DEFAULT now()
  )
`);

const T_HOLD = "t-legal-hold";
const T_NOAUTO = "t-autodelete-off";
const T_PURGE = "t-purge-ok";

await db.execute(sql`INSERT INTO tenants (id, name) VALUES
  (${T_HOLD}, 'Under Litigation Hold'), (${T_NOAUTO}, 'Auto-Delete Off'), (${T_PURGE}, 'Purge Enabled')`);
await db.execute(sql`INSERT INTO retention_policies (tenant_id, auto_delete_enabled, compliance_mode) VALUES
  (${T_HOLD}, true, 'legal_hold'),
  (${T_NOAUTO}, false, 'standard'),
  (${T_PURGE}, true, 'standard')`);

// Every tenant gets one offense and ARTIFACTS THAT ARE LONG EXPIRED.
for (const t of [T_HOLD, T_NOAUTO, T_PURGE]) {
  await db.execute(sql`INSERT INTO offenses (id, tenant_id, artifact_count) VALUES (${`off-${t}`}, ${t}, 3)`);
  for (let i = 0; i < 3; i++) {
    await db.execute(sql`
      INSERT INTO offense_artifacts (offense_id, tenant_id, artifact_type, value, source, retention_days, expires_at, created_at)
      VALUES (${`off-${t}`}, ${t}, 'ip_address', ${`203.0.113.${i}`}, 'auto', 90,
              NOW() - INTERVAL '10 days', NOW() - INTERVAL '100 days')
    `);
  }
}

const countFor = async (t: string) => {
  const r: any = await db.execute(sql`SELECT count(*)::int AS n FROM offense_artifacts WHERE tenant_id = ${t}`);
  return Number((r.rows ?? r)[0].n);
};
ok(await countFor(T_HOLD) === 3 && await countFor(T_NOAUTO) === 3 && await countFor(T_PURGE) === 3,
  "seeded 3 long-expired artifacts for each of the three tenants");

const { _enforceArtifactRetentionForTest } = await import("../server/artifactLifecycle");
const res = await _enforceArtifactRetentionForTest();

ok(await countFor(T_HOLD) === 3,
  "legal-hold tenant KEEPS all 3 expired artifacts (was: all deleted, hourly, for the life of the hold)");
ok(await countFor(T_NOAUTO) === 3,
  "auto-delete-OFF tenant KEEPS all 3 expired artifacts (the operator's explicit setting is honoured)");
ok(await countFor(T_PURGE) === 0,
  "purge-enabled tenant's expired artifacts ARE deleted (retention still works where it is allowed)");
ok(res.expired === 3, `exactly the 3 eligible artifacts were purged (got ${res.expired})`);
ok(res.skippedTenants === 2, `both ineligible tenants are counted as skipped (got ${res.skippedTenants})`);

console.log("\n=== live DB: artifact_count is refreshed only where artifacts were lost ===");
{
  const r: any = await db.execute(sql`SELECT id, artifact_count FROM offenses ORDER BY id`);
  const rows = (r.rows ?? r) as Array<{ id: string; artifact_count: number }>;
  const byId = new Map(rows.map((x) => [x.id, Number(x.artifact_count)]));
  ok(byId.get(`off-${T_PURGE}`) === 0, "the purged tenant's offense count is corrected to 0");
  ok(byId.get(`off-${T_HOLD}`) === 3, "the held tenant's offense count is untouched");
  ok(byId.get(`off-${T_NOAUTO}`) === 3, "the auto-delete-off tenant's offense count is untouched");
}

console.log("\n=== live DB: an unexpired artifact is never purged ===");
{
  await db.execute(sql`
    INSERT INTO offense_artifacts (offense_id, tenant_id, artifact_type, value, source, retention_days, expires_at, created_at)
    VALUES (${`off-${T_PURGE}`}, ${T_PURGE}, 'domain', 'still-fresh.example', 'auto', 365,
            NOW() + INTERVAL '30 days', NOW() - INTERVAL '1 day')
  `);
  // A zero-relevance, >365d-old artifact whose expiry is still in the FUTURE
  // (the long-retention evidence case Path 2 must not touch).
  await db.execute(sql`
    INSERT INTO offense_artifacts (offense_id, tenant_id, artifact_type, value, source, retention_days, expires_at, created_at, relevance_score)
    VALUES (${`off-${T_PURGE}`}, ${T_PURGE}, 'file_hash', 'longhold-evidence', 'auto', 730,
            NOW() + INTERVAL '365 days', NOW() - INTERVAL '400 days', 0)
  `);
  const before = await countFor(T_PURGE);
  await _enforceArtifactRetentionForTest();
  ok(await countFor(T_PURGE) === before && before === 2,
    "both unexpired artifacts survive — including the zero-relevance 730-day evidence item");
}

console.log("\n=== live DB: the purge DRAINS past one batch ===");
{
  // 2,300 expired artifacts > 2 batches of 1000. The old single-batch-per-cycle
  // shape would leave 1,300 behind.
  await db.execute(sql`
    INSERT INTO offense_artifacts (offense_id, tenant_id, artifact_type, value, source, retention_days, expires_at, created_at)
    SELECT ${`off-${T_PURGE}`}, ${T_PURGE}, 'ip_address', 'flood-' || g, 'auto', 90,
           NOW() - INTERVAL '5 days', NOW() - INTERVAL '95 days'
    FROM generate_series(1, 2300) g
  `);
  const r = await _enforceArtifactRetentionForTest();
  ok(r.expired === 2300, `all 2,300 expired rows drained in ONE cycle (got ${r.expired})`);
  ok(await countFor(T_PURGE) === 2, "only the two unexpired artifacts remain");
}

console.log("\n=== live DB: a tenant with NO policy row follows the default policy ===");
{
  const T_NEW = "t-no-policy";
  await db.execute(sql`INSERT INTO tenants (id, name) VALUES (${T_NEW}, 'No Policy')`);
  await db.execute(sql`INSERT INTO offenses (id, tenant_id, artifact_count) VALUES (${`off-${T_NEW}`}, ${T_NEW}, 1)`);
  await db.execute(sql`
    INSERT INTO offense_artifacts (offense_id, tenant_id, artifact_type, value, source, retention_days, expires_at, created_at)
    VALUES (${`off-${T_NEW}`}, ${T_NEW}, 'url', 'http://x.example', 'auto', 90, NOW() - INTERVAL '1 day', NOW() - INTERVAL '91 days')
  `);
  // No default policy exists yet → auto_delete defaults false → retained.
  await _enforceArtifactRetentionForTest();
  ok(await countFor(T_NEW) === 1,
    "with no policy and no default, nothing is purged (fails safe toward retention)");

  // Now add a purge-enabling default policy → the same artifact becomes eligible.
  await db.execute(sql`INSERT INTO retention_policies (tenant_id, is_default, auto_delete_enabled, compliance_mode)
                       VALUES (NULL, true, true, 'standard')`);
  await _enforceArtifactRetentionForTest();
  ok(await countFor(T_NEW) === 0, "once a purge-enabling DEFAULT policy exists, the artifact is purged");
  ok(await countFor(T_HOLD) === 3, "…and the legal-hold tenant is STILL untouched (its own policy overrides the default)");
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed > 0 ? 1 : 0);
