/**
 * Deleting an offense DETACHES its case — it never fails, and never destroys it.
 *
 * `cases.offense_id` referenced `offenses(id)` with no ON DELETE rule, so it
 * defaulted to NO ACTION. That was latent for as long as cases were rare: only
 * manual escalation created them. Once auto-case creation began firing from
 * every offense-creation path (correlation pipeline, alert stitching,
 * UEBA/BLADE, AI batch), nearly every high/critical offense had a case — and
 * `DELETE FROM offenses` started failing with 23503, blocking SIX end-to-end,
 * race and detection gates at their cleanup step (acceptance-e2e, detection-e2e,
 * blade-offense-find-or-create-race, offense-stitch-and-evidence,
 * offense-stitch-terminal-race, detection-threshold-precision).
 *
 * The rule is SET NULL, deliberately — never CASCADE:
 *   • a case is the investigation record (curated evidence + chain of custody),
 *     so deleting an offense must not silently destroy it;
 *   • the application already detached by hand on both delete paths
 *     (storage.ts deleteOffense, retentionEngine purge), so the database now
 *     agrees with the behavior the product already intended.
 *
 * The live half also proves the SELF-HEAL: every already-deployed database
 * carries the wrong rule, and CREATE TABLE IF NOT EXISTS silently no-ops on a
 * table that exists, so boot must actively repair the constraint.
 *
 * Usage: npx tsx tests/offense-delete-detaches-case.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
import { requireLiveDb } from "./_require-live-db";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}
const caseRoutes = readFileSync(join(root, "server", "caseRoutes.ts"), "utf8");

async function main() {
  console.log("\n=== the schema declares detach-on-delete in all three places ===");
  ok(/offenseId: varchar\("offense_id"\)\.references\(\(\) => offenses\.id, \{ onDelete: "set null" \}\)/.test(caseRoutes),
    "the drizzle table definition carries ON DELETE SET NULL");
  ok(/offense_id VARCHAR REFERENCES offenses\(id\) ON DELETE SET NULL,/.test(caseRoutes),
    "…the boot CREATE TABLE DDL carries it (fresh installs)");
  ok(/ALTER TABLE cases ADD CONSTRAINT cases_offense_id_fkey\s*\n?\s*FOREIGN KEY \(offense_id\) REFERENCES offenses\(id\) ON DELETE SET NULL/.test(caseRoutes),
    "…and boot REPAIRS an existing database, where CREATE TABLE IF NOT EXISTS would silently no-op");
  ok(/if \(rule && rule !== "n"\)/.test(caseRoutes),
    "the repair is conditional on the live rule being wrong — idempotent, like healMissingColumns");
  ok(!/onDelete: "cascade" \}\)[\s\S]{0,40}offense/.test(caseRoutes),
    "the rule is SET NULL, never CASCADE — deleting an offense must not destroy the investigation record");

  if (!requireLiveDb("the offense-delete detach behaviour")) {
    // partial run — requireLiveDb has already said so (and fails in CI)
  } else {
    console.log("\n=== live: an offense with a case deletes, and the case survives ===");
    const { sql } = await import("drizzle-orm");
    const { db } = await import("../server/db");
    const { randomUUID } = await import("crypto");
    const T = "offdel-detach-tenant";
    const offId = randomUUID(), caseId = randomUUID();

    await db.execute(sql`INSERT INTO tenants (id,name,contact_email) VALUES (${T},${T},${T+"@local"}) ON CONFLICT (id) DO NOTHING`);
    await db.execute(sql`DELETE FROM cases WHERE tenant_id=${T}`);
    await db.execute(sql`DELETE FROM offenses WHERE tenant_id=${T}`);

    // Force the pre-fix (deployed) state, then prove the repair fixes it.
    await db.execute(sql`ALTER TABLE cases DROP CONSTRAINT IF EXISTS cases_offense_id_fkey`);
    await db.execute(sql`ALTER TABLE cases ADD CONSTRAINT cases_offense_id_fkey FOREIGN KEY (offense_id) REFERENCES offenses(id)`);
    const ruleNow = async () => ((await db.execute(sql`SELECT confdeltype FROM pg_constraint WHERE conname='cases_offense_id_fkey'`)).rows as any[])[0]?.confdeltype;
    ok(await ruleNow() === "a", "precondition: the database is in the pre-fix NO ACTION state");

    // Boot the case-routes registration — ensureTables runs the repair.
    const { registerCaseRoutes } = await import("../server/caseRoutes");
    registerCaseRoutes(new Proxy({}, { get: () => () => {} }) as any);
    for (let i = 0; i < 40 && (await ruleNow()) !== "n"; i++) await new Promise(r => setTimeout(r, 250));
    ok(await ruleNow() === "n", "boot repaired the constraint to SET NULL on an already-deployed database");

    await db.execute(sql`INSERT INTO offenses (id,tenant_id,title,description,severity,status,source,category)
      VALUES (${offId},${T},'detach probe','x','critical','open','t','other')`);
    await db.execute(sql`INSERT INTO cases (id,tenant_id,title,offense_id,status,priority,severity)
      VALUES (${caseId},${T},'case for probe',${offId},'open','critical','critical')`);

    let deleteOk = true;
    try { await db.execute(sql`DELETE FROM offenses WHERE tenant_id=${T}`); }
    catch { deleteOk = false; }
    ok(deleteOk, "DELETE FROM offenses succeeds even though a case references the offense");

    const rows: any = await db.execute(sql`SELECT id, offense_id FROM cases WHERE id=${caseId}`);
    const kase = (rows.rows as any[])[0];
    ok(!!kase, "the case SURVIVED the offense delete (SET NULL, not CASCADE — evidence is not destroyed)");
    ok(kase?.offense_id === null, "…with its offense link detached to NULL");

    await db.execute(sql`DELETE FROM cases WHERE tenant_id=${T}`);
  }

  console.log(`\n${passed} passed, ${failed} failed`);
  process.exit(failed > 0 ? 1 : 0);
}
main().catch((e) => { console.error("FATAL", e); process.exit(1); });
