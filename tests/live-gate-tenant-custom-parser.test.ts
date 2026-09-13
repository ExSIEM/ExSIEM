/**
 * B47-P1-01 regression: the LIVE ingest gate must apply tenant-scoped custom
 * parsers (server/logGate.ts gateLog → parseLogLine).
 *
 * The Build 47 tenant-isolation audit found gateLog calling
 * `parseLogLine(text, undefined, ...)` — the tenantId was in scope but never
 * passed, so the custom-parser hook could not select the tenant's concrete
 * parser bucket and every deployed tenant parser was silently bypassed on
 * fresh ingestion (UI test + reparse worked; live data stored as built-in).
 * This test drives the SAME gate function the ingest routes call, with a real
 * DB-loaded parser, and asserts:
 *   - Tenant A's line is attributed to Tenant A's custom parser, with the
 *     parser's default category/source and extracted fields.
 *   - Tenant B receives NO custom attribution for the identical line
 *     (falls through to the built-in CEF parser) — no cross-tenant bleed.
 *
 * Live (real engine + DB). Registered in the db-simulation CI job. Skips
 * cleanly when no reachable Postgres.
 * Run: DATABASE_URL=... npx tsx tests/live-gate-tenant-custom-parser.test.ts
 */
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "7c1f9a4e2b6d80f35a9e1c47db02f68a3e5c7190a4bd2f86c0e93157a2d4b6f8";
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "9d3b1e7a5c208f46b9e0d24c17a3f5089b6e42d1c78a0f395e6b1d84c2a70f53";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(c: any, m: string) { if (c) { passed++; console.log("  PASS", m); } else { failed++; failures.push(m); console.log("  FAIL", m); } }

const A = "lgtenant_a";
const B = "lgtenant_b";
const PARSER_NAME = "lgtcp-tenant-a-firepower";
// A real Firepower CEF line (the corpus record the Build 47 audit used).
const CEF_LINE = `CEF:0|Cisco|Firepower|7.2.0|430001|OS-WINDOWS SMB remote code execution attempt|10|src=91.92.240.113 dst=10.20.30.80 dpt=445 act=block msg=OS-WINDOWS SMB remote code execution attempt firewallpolicy=Default ingresszone=External`;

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

  for (const [id, name] of [[A, "LG-A"], [B, "LG-B"]]) {
    await pool.query(
      `INSERT INTO tenants (id, name, contact_email) VALUES ($1, $2, $3) ON CONFLICT (id) DO NOTHING`,
      [id, name, `${name}@lgtcp.test`],
    ).catch(() => {});
  }

  // The same shape of parser the audit deployed through the UI: exact Firepower
  // CEF detection, tenant-scoped to A, custom source/category, field extraction.
  await pool.query(`DELETE FROM custom_parsers WHERE name = $1`, [PARSER_NAME]).catch(() => {});
  await pool.query(
    `INSERT INTO custom_parsers (id, tenant_id, name, is_enabled, priority, detect_regex, detect_contains, field_rules, default_source, default_category, default_level)
     VALUES (gen_random_uuid(), $1, $2, true, 10, $3, $4, $5, 'lgtcp-tuned-firepower', 'lgtcp-tenant-a-tuned', 'info')`,
    [
      A, PARSER_NAME,
      "CEF:0\\|Cisco\\|Firepower",
      "CEF:0|Cisco|Firepower",
      JSON.stringify([
        { field: "sourceIp", regex: "src=([\\d.]+)", group: 1 },
        { field: "destinationIp", regex: "dst=([\\d.]+)", group: 1 },
        { field: "port", regex: "dpt=(\\d+)", group: 1, type: "number" },
        { field: "action", regex: "act=(\\w+)", group: 1 },
      ]),
    ],
  );

  try {
    const { refreshCustomParsers, tryCustomParsers, isBuiltInOverridden } = await import("../server/customParserEngine");
    // server/index.ts wires the engine into the parser chain at startup; this
    // test process must do the same or the custom-parser path is silently absent.
    const { setCustomParserHook } = await import("../server/logParsers");
    setCustomParserHook(tryCustomParsers, isBuiltInOverridden);
    const n = await refreshCustomParsers();
    ok(n >= 1, `refreshCustomParsers loaded the parser (compiled ${n})`);

    // Drive the LIVE gate — the exact function the batch/syslog/agent ingest
    // routes call — not the parser engine directly. This is what B47-P1-01 broke.
    const { gateLog } = await import("../server/logGate");
    const { sameLogCategory } = await import("../shared/logCategory");

    const resA = await gateLog(CEF_LINE, "firepower-cef-audit", "error", "security", A);
    ok(resA.parserUsed === `custom:${PARSER_NAME}`,
      `live gate attributes Tenant A's line to Tenant A's custom parser (got ${resA.parserUsed})`);
    // Folded: parseLogLine canonicalises every category it returns
    // (`-`/space → `_`, lower-case) so one concept is one bucket, custom
    // parsers included — the tenant's default_category is stored as
    // `lgtcp_tenant_a_tuned`. Compare the concept, not the spelling.
    ok(sameLogCategory(resA.category, "lgtcp-tenant-a-tuned"),
      `live gate stores the custom parser's category for Tenant A (got ${resA.category})`);
    ok(resA.parsedFields.sourceIp === "91.92.240.113" && resA.parsedFields.destinationIp === "10.20.30.80",
      "live gate carries the custom parser's extracted IPs for Tenant A");
    ok(resA.parsedFields.port === 445 && resA.parsedFields.action === "block",
      "live gate carries the custom parser's extracted port/action for Tenant A");

    const resB = await gateLog(CEF_LINE, "firepower-cef-audit", "error", "security", B);
    ok(resB.parserUsed !== `custom:${PARSER_NAME}`,
      `Tenant A's parser is NOT applied to Tenant B's identical live line (got ${resB.parserUsed})`);
    ok((resB.parserUsed ?? "").startsWith("custom:") === false,
      "Tenant B's line falls through to a built-in parser, not any custom attribution");
    ok(!sameLogCategory(resB.category, "lgtcp-tenant-a-tuned"),
      `Tenant B does not inherit Tenant A's tuned category (got ${resB.category})`);

    // No tenant context at all (system/global lines): must not pick up A's parser.
    const resNone = await gateLog(CEF_LINE, "firepower-cef-audit", "error", "security", undefined);
    ok(resNone.parserUsed !== `custom:${PARSER_NAME}`,
      `a tenantless line is NOT parsed by Tenant A's parser (got ${resNone.parserUsed})`);
  } finally {
    await pool.query(`DELETE FROM custom_parsers WHERE name = $1`, [PARSER_NAME]).catch(() => {});
    await pool.query(`DELETE FROM tenants WHERE id IN ($1,$2)`, [A, B]).catch(() => {});
    await pool.end().catch(() => {});
  }

  console.log("");
  console.log("  Live-gate tenant custom-parser application: " + passed + " passed, " + failed + " failed");
  if (failed > 0) { console.log("Failures:\n  - " + failures.join("\n  - ")); process.exit(1); }
  console.log("OK - the live gate applies tenant-scoped custom parsers for the owning tenant only (B47-P1-01).");
  process.exit(0);
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });
