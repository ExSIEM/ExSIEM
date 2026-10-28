/**
 * B47-P2-01 regression: tenant-facing custom-parser statistics must be
 * tenant-scoped (server/customParserEngine.ts getTenantParserStats,
 * served by GET /api/custom-parsers/stats).
 *
 * The Build 47 audit showed Tenant B's Custom Parsers page reporting
 * "1 custom parsers loaded" after Tenant A deployed a rule — process-wide
 * engine state (including built-in override names) disclosed to every tenant.
 * The tenant stats shape must report only:
 *   - the tenant's own rule count,
 *   - the count of intentionally-global (NULL-tenant) rules that apply to all,
 *   - their sum,
 * and must NOT carry other tenants' parser/override metadata.
 *
 * Live (real engine + DB). Registered in the db-simulation CI job. Skips
 * cleanly when no reachable Postgres.
 * Run: DATABASE_URL=... npx tsx tests/custom-parser-tenant-stats.test.ts
 */
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "7c1f9a4e2b6d80f35a9e1c47db02f68a3e5c7190a4bd2f86c0e93157a2d4b6f8";
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "9d3b1e7a5c208f46b9e0d24c17a3f5089b6e42d1c78a0f395e6b1d84c2a70f53";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(c: any, m: string) { if (c) { passed++; console.log("  PASS", m); } else { failed++; failures.push(m); console.log("  FAIL", m); } }

const A = "cpstats_tenant_a";
const B = "cpstats_tenant_b";

function realDb(url: string | undefined): boolean {
  return !!url && !/localhost:5432\/t\b|:\/\/t:t@|novalue/.test(url);
}

async function main() {
  const url = process.env.DATABASE_URL;
  if (!realDb(url)) {
    console.log("  (skipped — no reachable Postgres; DATABASE_URL not a live DB)");
    console.log("OK - skipped (no DB).");
    process.exit(0);
  }

  const pg: any = await import("pg");
  const { Pool } = pg.default ?? pg;
  const pool = new Pool({ connectionString: url, max: 4 });
  try { await pool.query("SELECT 1"); } catch { await pool.end().catch(() => {}); console.log("  (skipped — DB unreachable)"); process.exit(0); }

  await pool.query(`CREATE TABLE IF NOT EXISTS tenants (id varchar PRIMARY KEY, name text, contact_email text)`);
  await pool.query(`CREATE TABLE IF NOT EXISTS custom_parsers (
    id varchar PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id varchar, name text NOT NULL,
    description text, is_enabled boolean DEFAULT true, priority integer DEFAULT 100,
    detect_regex text NOT NULL, detect_contains text, field_rules jsonb NOT NULL,
    default_source text, default_category text, default_level text DEFAULT 'info',
    timestamp_field text, timestamp_format text, overrides_built_in text,
    match_count integer DEFAULT 0, last_match_at timestamp, error_count integer DEFAULT 0,
    last_error text, created_by varchar, created_at timestamp DEFAULT now(), updated_at timestamp DEFAULT now()
  )`);

  for (const [id, name] of [[A, "S-A"], [B, "S-B"]]) {
    await pool.query(
      `INSERT INTO tenants (id, name, contact_email) VALUES ($1, $2, $3) ON CONFLICT (id) DO NOTHING`,
      [id, name, `${name}@cpstats.test`],
    ).catch(() => {});
  }

  async function insertParser(tenantId: string | null, name: string) {
    await pool.query(
      `INSERT INTO custom_parsers (id, tenant_id, name, is_enabled, priority, detect_regex, detect_contains, field_rules, default_source, default_category)
       VALUES (gen_random_uuid(), $1, $2, true, 100, $3, $4, $5, 'cpstats', 'test')`,
      [tenantId, name, "CPSTATSMARK", "CPSTATSMARK", "[]"],
    );
  }

  await pool.query(`DELETE FROM custom_parsers WHERE name LIKE 'cpstats-%'`).catch(() => {});
  await insertParser(A, "cpstats-tenant-a");   // STATS-01: one concrete Tenant A rule
  await insertParser(null, "cpstats-global");  // STATS-02: one explicitly global rule

  try {
    const { refreshCustomParsers, getTenantParserStats, getCustomParserStats } = await import("../server/customParserEngine");
    const n = await refreshCustomParsers();
    ok(n >= 2, `refreshCustomParsers loaded the fixtures (compiled ${n})`);

    // STATS-01: owner sees its rule; a peer tenant sees zero of its own.
    const a = getTenantParserStats(A);
    const b = getTenantParserStats(B);
    ok(a.tenantParserCount >= 1, `Tenant A reports its own rule (tenantParserCount=${a.tenantParserCount})`);
    ok(b.tenantParserCount === 0, `Tenant B reports 0 own rules (tenantParserCount=${b.tenantParserCount})`);

    // STATS-02: the explicitly global rule counts for every tenant, labelled global.
    ok(a.effectiveGlobalParserCount >= 1 && b.effectiveGlobalParserCount === a.effectiveGlobalParserCount,
      `global rule counted identically for A and B (effectiveGlobalParserCount=${b.effectiveGlobalParserCount})`);
    ok(a.effectiveParserCount === a.tenantParserCount + a.effectiveGlobalParserCount,
      "effectiveParserCount = own + global for Tenant A");
    ok(b.effectiveParserCount === b.tenantParserCount + b.effectiveGlobalParserCount,
      "effectiveParserCount = own + global for Tenant B");

    // Disclosure check: the tenant shape must not carry process-wide metadata —
    // no override names, no compiled-parser lists, nothing beyond the counts.
    // inheritedParserCount (tenant hierarchy, phase 2b) is a COUNT of parsers inherited from the tenants above — never their names.
    const allowed = new Set(["tenantId", "tenantParserCount", "effectiveGlobalParserCount", "inheritedParserCount", "effectiveParserCount", "lastRefresh"]);
    const extraKeys = Object.keys(b).filter((k) => !allowed.has(k));
    ok(extraKeys.length === 0, `tenant stats expose only scoped counts (extra keys: ${extraKeys.join(",") || "none"})`);
    ok(!("overrides" in (b as any)) && !("loaded" in (b as any)),
      "tenant stats do not include the platform 'loaded'/'overrides' fields");

    // The platform diagnostics shape still exists for superadmin use.
    const platform = getCustomParserStats();
    ok(typeof platform.loaded === "number" && Array.isArray(platform.overrides),
      "platform diagnostics (superadmin route) retain loaded/overrides");
  } finally {
    await pool.query(`DELETE FROM custom_parsers WHERE name LIKE 'cpstats-%'`).catch(() => {});
    await pool.query(`DELETE FROM tenants WHERE id IN ($1,$2)`, [A, B]).catch(() => {});
    await pool.end().catch(() => {});
  }

  console.log("");
  console.log("  Custom-parser tenant stats scoping: " + passed + " passed, " + failed + " failed");
  if (failed > 0) { console.log("Failures:\n  - " + failures.join("\n  - ")); process.exit(1); }
  console.log("OK - tenant-facing parser stats are tenant-scoped; platform diagnostics stay superadmin-only (B47-P2-01).");
  process.exit(0);
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });
