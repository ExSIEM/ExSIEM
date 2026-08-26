/**
 * Universal exact-title offense stitch: one issue, one open offense.
 *
 * After the offense-storm remediation (rate breaker + AI dedup), a live
 * estate still showed the residue of the remaining hole: 1,843 open
 * `soar_playbook` offenses — overwhelmingly byte-identical titles from the
 * same re-triggering playbook — plus thousands from stitching. Dedup was
 * per-engine, two creators had none (SOAR create_ticket, AI-analyst
 * create_ticket), and no creator recognized an identical incident already
 * opened by a different engine. Every duplicate offense also dragged an
 * auto-created case into the queue, so one recurring issue flooded both
 * queues with copies of itself.
 *
 * The fix is `server/offenseTitleStitch.ts` — an advisory-locked
 * find-or-create by exact (tenant, title) that every automated creator now
 * uses (SOAR, AI-analyst, AI batch) or mirrors inline inside its own larger
 * transaction (correlation engine, alert stitching): an open/investigating
 * offense with the same title in the last 24h absorbs the recurrence
 * (severity rolled UP, never down; last_updated refreshed), and the existing
 * offense already owns its case, so nothing new lands in the case queue.
 *
 * This gate pins the helper's live behavior against a real PostgreSQL
 * (concurrency included — the advisory lock is the whole point) and the
 * wiring from source. Run: npx tsx tests/offense-title-stitch.test.ts
 * (DB half needs DATABASE_URL; see tests/_require-live-db.ts.)
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { requireLiveDb } from "./_require-live-db";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n=== source: the helper is a locked, breaker-gated find-or-create ===");
{
  const src = readFileSync(join(ROOT, "server", "offenseTitleStitch.ts"), "utf8");
  ok(src.includes(":title-stitch:") && src.includes("pg_advisory_xact_lock(hashtext("),
    "probe + insert are serialized under pg_advisory_xact_lock(hashtext(tenant + ':title-stitch:' + title))");
  ok(/status IN \('open','investigating'\)/.test(src),
    "only an ACTIVE (open/investigating) offense absorbs a recurrence — settled incidents never re-accrete");
  ok(/last_updated >= NOW\(\)/.test(src),
    "the reuse window is bounded (default 24h) — a days-later recurrence opens a fresh offense");
  const gate = src.indexOf("offenseCreationAllowed(");
  const ins = src.indexOf("tx.insert(offenses)");
  ok(gate >= 0 && ins >= 0 && gate < ins,
    "the storm breaker still gates the INSERT branch; the stitch branch is never rate-limited");
}

console.log("\n=== source: every creator stitches by title before creating ===");
{
  // Helper users: the call must appear before the row's source tag.
  for (const [file, tag] of [
    ["server/soarEngine.ts", '"soar_playbook"'],
    ["server/agenticAI.ts", '"ai-analyst"'],
    ["server/realtimePipeline.ts", '"ai_batch"'],
  ] as const) {
    const src = readFileSync(join(ROOT, file), "utf8");
    const re = new RegExp(`findOrCreateOffenseByTitle\\([\\s\\S]{0,600}?${tag.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}`);
    ok(re.test(src), `${file} routes its ${tag} creation through findOrCreateOffenseByTitle()`);
  }
  // Inline mirrors: the :title-stitch: lock + probe must appear BEFORE the
  // creator's breaker gate (which immediately precedes its insert).
  const rp = readFileSync(join(ROOT, "server", "realtimePipeline.ts"), "utf8");
  const rpProbe = rp.indexOf(":title-stitch:");
  const rpGate = rp.indexOf('offenseCreationAllowed(tenantId, "correlation_engine")');
  ok(rpProbe >= 0 && rpGate >= 0 && rpProbe < rpGate,
    "realtimePipeline.ts: the correlation create branch probes same-title open offenses (the only dedup reaching rule-less agent-detection alerts) before creating");
  const as = readFileSync(join(ROOT, "server", "alertStitchingEngine.ts"), "utf8");
  const asProbe = as.indexOf(":title-stitch:");
  const asGate = as.indexOf('offenseCreationAllowed(alert.tenantId, "alert_stitching")');
  ok(asProbe >= 0 && asGate >= 0 && asProbe < asGate,
    "alertStitchingEngine.ts: the create-new branch probes same-title open offenses before creating");
  ok(/if \(titleStitchEnabled\(\)\)/.test(rp) && /if \(titleStitchEnabled\(\)\)/.test(as),
    "both inline mirrors honor the OFFENSE_TITLE_STITCH_ENABLED switch, same as the helper");
}


if (!requireLiveDb("the exact-title stitch behaviour")) {
  // partial run — requireLiveDb has already said so (and fails in CI)
  console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed (live half NOT VERIFIED)`);
  if (failed) failures.forEach((f) => console.log(`  • ${f}`));
  process.exit(failed === 0 ? 0 : 1);
}

const { sql } = await import("drizzle-orm");
const { db } = await import("../server/db");
const { findOrCreateOffenseByTitle, titleStitchEnabled } = await import("../server/offenseTitleStitch");
const { _resetOffenseStormBreaker } = await import("../server/offenseStormBreaker");

console.log("\n=== the stitch is a setting: ON by default, explicit-false to disable ===");
{
  delete process.env.OFFENSE_TITLE_STITCH_ENABLED;
  ok(titleStitchEnabled() === true, "unset → ON (the default protects case management out of the box)");
  for (const v of ["false", "0", "off", " FALSE "]) {
    process.env.OFFENSE_TITLE_STITCH_ENABLED = v;
    ok(titleStitchEnabled() === false, `explicit '${v.trim()}' → OFF`);
  }
  for (const v of ["true", "1", "yes", "banana"]) {
    process.env.OFFENSE_TITLE_STITCH_ENABLED = v;
    ok(titleStitchEnabled() === true, `'${v}' → stays ON (only an explicit false/0/off disables the valve)`);
  }
  delete process.env.OFFENSE_TITLE_STITCH_ENABLED;
}

const T = "title-stitch-tenant";
const TITLE = "SOAR: Block malicious IP 203.0.113.7";
const row = (severity: string, title = TITLE) => ({
  tenantId: T, title, description: "gate exercise", severity,
  status: "open", source: "soar_playbook", category: "other", lastUpdated: new Date(),
});
const openCount = async (title = TITLE) =>
  Number(((await db.execute(sql`SELECT count(*) c FROM offenses WHERE tenant_id=${T} AND title=${title} AND status IN ('open','investigating')`)).rows as any[])[0].c);
const sevOf = async (id: string) =>
  ((await db.execute(sql`SELECT severity FROM offenses WHERE id=${id}`)).rows as any[])[0]?.severity;

await db.execute(sql`INSERT INTO tenants (id,name,contact_email) VALUES (${T},${T},${T + "@local"}) ON CONFLICT (id) DO NOTHING`);
await db.execute(sql`DELETE FROM offenses WHERE tenant_id=${T}`);
_resetOffenseStormBreaker();

console.log("\n=== live: the same title absorbs, a new title creates ===");
{
  const a = await findOrCreateOffenseByTitle(T, TITLE, row("medium"));
  ok(a?.created === true, "first occurrence creates the offense");
  const b = await findOrCreateOffenseByTitle(T, TITLE, row("high"));
  ok(b?.created === false && b?.id === a?.id, "an identical recurrence stitches into the SAME offense — no second row");
  ok((await openCount()) === 1, "exactly one open offense holds the issue");
  ok((await sevOf(a!.id)) === "high", "severity rolled UP with the recurrence");
  const c = await findOrCreateOffenseByTitle(T, TITLE, row("low"));
  ok(c?.created === false && (await sevOf(a!.id)) === "high", "…and never rolls DOWN");
  const d = await findOrCreateOffenseByTitle(T, "SOAR: entirely different issue", row("medium", "SOAR: entirely different issue"));
  ok(d?.created === true && d?.id !== a?.id, "a different title is a different issue and creates fresh");
}

console.log("\n=== live: settled incidents never re-accrete ===");
{
  await db.execute(sql`UPDATE offenses SET status='closed', resolved_at=now() WHERE tenant_id=${T} AND title=${TITLE}`);
  const e = await findOrCreateOffenseByTitle(T, TITLE, row("medium"));
  ok(e?.created === true, "once the offense is closed, a recurrence opens a FRESH offense instead of burying itself in the settled one");
  ok((await openCount()) === 1, "…and the open set holds exactly the fresh one");
}

console.log("\n=== live: concurrent duplicates collapse to one row (the advisory lock) ===");
{
  await db.execute(sql`DELETE FROM offenses WHERE tenant_id=${T}`);
  const CONC = "SOAR: concurrent duplicate check";
  const results = await Promise.all(Array.from({ length: 8 }, () =>
    findOrCreateOffenseByTitle(T, CONC, row("medium", CONC))));
  const created = results.filter((r) => r?.created).length;
  ok(created === 1, `8 concurrent same-title creators produced exactly 1 new offense (got ${created})`);
  ok(new Set(results.map((r) => r?.id)).size === 1, "…and all 8 callers were handed the same offense id");
  ok((await openCount(CONC)) === 1, "…confirmed in the table");
}

console.log("\n=== live: the off switch really turns it off (and back on) ===");
{
  await db.execute(sql`DELETE FROM offenses WHERE tenant_id=${T}`);
  const SW = "SOAR: switch check";
  const a = await findOrCreateOffenseByTitle(T, SW, row("medium", SW));
  ok(a?.created === true, "stitch ON: first occurrence creates");
  process.env.OFFENSE_TITLE_STITCH_ENABLED = "false";
  const b = await findOrCreateOffenseByTitle(T, SW, row("medium", SW));
  ok(b?.created === true && b?.id !== a?.id,
    "stitch OFF: the identical recurrence opens its OWN offense — the operator asked for every occurrence separately");
  ok((await openCount(SW)) === 2, "…two open offenses exist, as configured");
  delete process.env.OFFENSE_TITLE_STITCH_ENABLED;
  const c = await findOrCreateOffenseByTitle(T, SW, row("medium", SW));
  ok(c?.created === false, "back ON: the next recurrence stitches again (into the most recent open offense)");
  ok((await openCount(SW)) === 2, "…and no third row appeared");
}

console.log("\n=== live: the breaker gates creation but never stitching ===");
{
  await db.execute(sql`DELETE FROM offenses WHERE tenant_id=${T}`);
  process.env.OFFENSE_RATE_MAX_PER_MIN = "1";
  _resetOffenseStormBreaker();
  const a = await findOrCreateOffenseByTitle(T, "SOAR: breaker probe A", row("medium", "SOAR: breaker probe A"));
  ok(a?.created === true, "the first (in-cap) creation succeeds");
  const b = await findOrCreateOffenseByTitle(T, "SOAR: breaker probe B", row("medium", "SOAR: breaker probe B"));
  ok(b === null, "a second NEW title in the window is refused by the breaker (caller sees null, not an exception)");
  const c = await findOrCreateOffenseByTitle(T, "SOAR: breaker probe A", row("high", "SOAR: breaker probe A"));
  ok(c?.created === false && c?.id === a?.id, "stitching into the existing offense still works while the breaker is open");
  delete process.env.OFFENSE_RATE_MAX_PER_MIN;
  _resetOffenseStormBreaker();
}

await db.execute(sql`DELETE FROM offenses WHERE tenant_id=${T}`);

console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); failures.forEach((f) => console.log(`  • ${f}`)); }
process.exit(failed === 0 ? 0 : 1);
