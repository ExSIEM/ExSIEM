/**
 * Custom parsers with tenant_id = '' must not contaminate every tenant's log stream
 * (server/customParserEngine.ts refreshCustomParsers / tryCustomParsers).
 *
 * tryCustomParsers applies the `parsersGlobal` bucket to EVERY tenant's line, and
 * refreshCustomParsers routed any FALSY tenantId into that bucket via `if (p.tenantId)`
 * — so a row with tenant_id = '' (empty string, not the intentional NULL "global"
 * parser) would parse every tenant's stream. This is the same tenant-confusion hazard
 * refreshCorrelationRules was hardened against (isNotNull + ne(tenantId, "")). Custom
 * parsers DO support a legitimate NULL-tenant global parser, so the fix excludes only
 * the empty-string case (`if (p.tenantId === "") continue;`), keeping NULL global.
 *
 * Live (real engine + DB). Registered in the db-simulation CI job. Skips cleanly when
 * no reachable Postgres. Run: DATABASE_URL=... npx tsx tests/custom-parser-empty-tenant-isolation.test.ts
 */
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "7c1f9a4e2b6d80f35a9e1c47db02f68a3e5c7190a4bd2f86c0e93157a2d4b6f8";
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "9d3b1e7a5c208f46b9e0d24c17a3f5089b6e42d1c78a0f395e6b1d84c2a70f53";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(c: any, m: string) { if (c) { passed++; console.log("  PASS", m); } else { failed++; failures.push(m); console.log("  FAIL", m); } }

const A = "cpdrift_tenant_a";
const B = "cpdrift_tenant_b";
const GLOBAL_MARK = "CPDRIFTGLOBAL";
const EMPTY_MARK = "CPDRIFTEMPTY";
const A_MARK = "CPDRIFTTENANTA";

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

  // Ensure tables exist (no-op against the real schema in CI; minimal locally).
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

  // Tenants (incl. the empty-string tenant the FK needs in CI).
  for (const [id, name] of [[A, "A"], [B, "B"], ["", "empty"]]) {
    await pool.query(
      `INSERT INTO tenants (id, name, contact_email) VALUES ($1, $2, $3) ON CONFLICT (id) DO NOTHING`,
      [id, name, `${name}@cpdrift.test`],
    ).catch(() => {});
  }

  async function insertParser(tenantId: string | null, name: string, mark: string) {
    await pool.query(
      `INSERT INTO custom_parsers (id, tenant_id, name, is_enabled, priority, detect_regex, detect_contains, field_rules, default_source, default_category)
       VALUES (gen_random_uuid(), $1, $2, true, 100, $3, $4, $5, 'cpdrift', 'test')`,
      [tenantId, name, ".*", mark, "[]"],
    );
  }

  // Clean any leftovers from a previous run, then insert fresh.
  await pool.query(`DELETE FROM custom_parsers WHERE name LIKE 'cpdrift-%'`).catch(() => {});
  await insertParser(null, "cpdrift-global", GLOBAL_MARK); // intentional NULL-tenant global
  await insertParser("", "cpdrift-empty", EMPTY_MARK);      // malformed empty-string tenant
  await insertParser(A, "cpdrift-tenanta", A_MARK);         // concrete tenant A

  try {
    const { refreshCustomParsers, tryCustomParsers } = await import("../server/customParserEngine");
    const n = await refreshCustomParsers();
    ok(n >= 3, `refreshCustomParsers loaded the parsers (compiled ${n})`);

    // NULL-tenant global parser applies to ANY tenant.
    ok(tryCustomParsers(`event ${GLOBAL_MARK} here`, B) !== null,
      "a NULL-tenant (global) parser still matches another tenant's line");

    // Empty-string-tenant parser must NOT apply to any tenant (the fix).
    ok(tryCustomParsers(`event ${EMPTY_MARK} here`, B) === null,
      "an empty-string-tenant parser does NOT match tenant B's line (no cross-tenant contamination)");
    ok(tryCustomParsers(`event ${EMPTY_MARK} here`, A) === null,
      "an empty-string-tenant parser does NOT match tenant A's line either (dropped entirely)");

    // Concrete-tenant parser is scoped to its own tenant.
    ok(tryCustomParsers(`event ${A_MARK} here`, A) !== null,
      "a concrete-tenant parser matches its own tenant's line");
    ok(tryCustomParsers(`event ${A_MARK} here`, B) === null,
      "a concrete-tenant parser does NOT match another tenant's line");
  } finally {
    await pool.query(`DELETE FROM custom_parsers WHERE name LIKE 'cpdrift-%'`).catch(() => {});
    await pool.query(`DELETE FROM tenants WHERE id IN ($1,$2,$3)`, [A, B, ""]).catch(() => {});
    await pool.end().catch(() => {});
  }

  console.log("");
  console.log("  Custom-parser empty-tenant isolation: " + passed + " passed, " + failed + " failed");
  if (failed > 0) { console.log("Failures:\n  - " + failures.join("\n  - ")); process.exit(1); }
  console.log("OK - an empty-string-tenant custom parser never contaminates other tenants; NULL-tenant global still applies.");
  process.exit(0);
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });
