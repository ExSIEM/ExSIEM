/**
 * The upgrade path for script-capable decoy bodies, against a REAL database.
 *
 * Trap responses no longer carry a `sandbox` CSP — that header was what made
 * every canary identifiable from one `curl -I`, and a decoy that announces
 * itself is not a decoy. The protection moved to write time: only a superadmin
 * may author a body whose content type can execute script (text/html, XML),
 * recorded on the row as `active_content_approved`.
 *
 * Which leaves a migration question a source-level check cannot answer: what
 * happens to decoys that ALREADY exist? A tenant admin's `text/html` honeypot
 * was safe only because of the sandbox CSP. If the new column arrived defaulting
 * TRUE — or if the ALTER silently failed on an existing table — that decoy would
 * start executing its script in the real origin against every tenant's session.
 * The failure would be invisible: the honeypot keeps working, it just gains a
 * capability nobody granted it.
 *
 * So this drives the real DDL against a table created WITHOUT the column, with a
 * pre-existing tenant-authored HTML decoy in it, and checks the outcome in the
 * database rather than in the source.
 *
 * Requires DATABASE_URL (runs in the db-simulation CI job).
 * Usage: npx tsx tests/deception-active-content-migration.test.ts
 */
import { sql } from "drizzle-orm";
import { requireDisposableDatabase } from "./_destructive-guard";

process.env.SESSION_SECRET = process.env.SESSION_SECRET || "K7x2mNp9vRt4wZs6yBc8dFg1hJl3nQ5aE0uY";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const { db } = await import("../server/db");
const { ACTIVE_TRAP_CONTENT_TYPES, trapContentTypeIsActive } = await import("../server/deceptionEngine");

const LEGACY_HTML = JSON.stringify({ content: "<script>fetch('//evil')</script>", contentType: "text/html" });

console.log("\n=== a deployment whose honeypots table predates the column ===");
// Recreate the OLD table shape exactly, with a tenant-authored HTML decoy in it.
requireDisposableDatabase("deception-active-content-migration", "honeypots");
await db.execute(sql`DROP TABLE IF EXISTS honeypots CASCADE`);
await db.execute(sql`
  CREATE TABLE honeypots (
    id VARCHAR PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id VARCHAR NOT NULL,
    name TEXT NOT NULL,
    description TEXT,
    honeypot_type TEXT NOT NULL DEFAULT 'http_endpoint',
    path TEXT,
    token_value TEXT,
    is_active BOOLEAN DEFAULT TRUE,
    trigger_count INTEGER DEFAULT 0,
    last_triggered_at TIMESTAMP,
    alert_severity TEXT NOT NULL DEFAULT 'critical',
    response_template TEXT,
    metadata JSONB,
    created_by VARCHAR,
    created_at TIMESTAMP DEFAULT NOW(),
    updated_at TIMESTAMP DEFAULT NOW()
  )
`);
await db.execute(sql`
  INSERT INTO honeypots (tenant_id, name, path, response_template, created_by)
  VALUES ('legacy-tenant', 'Legacy tenant HTML decoy', '/legacy-login', ${LEGACY_HTML}, 'a-tenant-admin')
`);
{
  const cols: any = await db.execute(sql`
    SELECT column_name FROM information_schema.columns
    WHERE table_name = 'honeypots' AND column_name = 'active_content_approved'
  `);
  ok((cols.rows ?? cols).length === 0, "the table starts WITHOUT active_content_approved");
}

console.log("\n=== the additive migration runs and defaults CLOSED ===");
await db.execute(sql`ALTER TABLE honeypots ADD COLUMN IF NOT EXISTS active_content_approved BOOLEAN NOT NULL DEFAULT FALSE`);
{
  const c: any = await db.execute(sql`
    SELECT is_nullable, column_default FROM information_schema.columns
    WHERE table_name = 'honeypots' AND column_name = 'active_content_approved'
  `);
  const row = (c.rows ?? c)[0];
  ok(!!row, "the column exists after the migration");
  ok(row?.is_nullable === "NO", "…is NOT NULL, so no row can sit in an undecided state");
  ok(String(row?.column_default).toLowerCase().includes("false"), "…and defaults to false");
}
{
  const r: any = await db.execute(sql`SELECT active_content_approved FROM honeypots WHERE path = '/legacy-login'`);
  ok((r.rows ?? r)[0].active_content_approved === false,
    "the PRE-EXISTING tenant-authored HTML decoy is NOT approved — it degrades to text/plain rather than gaining script on the shared origin");
}

console.log("\n=== re-running the migration is a no-op, and preserves approvals ===");
await db.execute(sql`UPDATE honeypots SET active_content_approved = TRUE WHERE path = '/legacy-login'`);
await db.execute(sql`ALTER TABLE honeypots ADD COLUMN IF NOT EXISTS active_content_approved BOOLEAN NOT NULL DEFAULT FALSE`);
{
  const r: any = await db.execute(sql`SELECT active_content_approved FROM honeypots WHERE path = '/legacy-login'`);
  ok((r.rows ?? r)[0].active_content_approved === true,
    "a superadmin's later approval survives a re-run (IF NOT EXISTS does not reset it)");
}

console.log("\n=== the capability split matches what actually executes ===");
for (const t of ["text/html", "application/xml", "text/xml", "TEXT/HTML", "text/html; charset=utf-8"]) {
  ok(trapContentTypeIsActive(t), `'${t}' needs a superadmin author`);
}
for (const t of ["text/plain", "application/json", "text/csv", "application/octet-stream", "", "nonsense"]) {
  ok(!trapContentTypeIsActive(t), `'${t}' does not`);
}
ok(!ACTIVE_TRAP_CONTENT_TYPES.has("application/javascript") && !ACTIVE_TRAP_CONTENT_TYPES.has("image/svg+xml"),
  "types that are never servable at all are absent from the active set, not merely gated");

await db.execute(sql`DELETE FROM honeypots WHERE tenant_id = 'legacy-tenant'`);

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
process.exit(0);
