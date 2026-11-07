/**
 * V72-AI-001: an AI-generated aggregate ExQL query can no longer report an
 * unqualified false zero over matching telemetry.
 *
 * The V72 validation seeded eight SSH failed-password events from
 * 198.51.100.44, asked "show failed SSH logins from 198.51.100.44", and got
 * HTTP 200, totalCount 0, "No results found", and LOW-RISK language — while
 * plain source-IP search returned 27 rows. Two cooperating causes:
 *
 *  1. The generated `where src:198.51.100.44 AND (… OR port:22)` used the
 *     field:value COLON shortcut inside `where`. parseWhereClause had no rule
 *     for it: those leaves parsed to null and were SILENTLY DROPPED — losing
 *     the source-IP constraint (and, in AND chains, silently WIDENING other
 *     queries).
 *  2. performAiLogSearch ran its zero-result consistency probe only for
 *     non-aggregate results; `count by` output bypassed it, so the zero came
 *     back with no warning, no fallback, and synthesized low-risk narrative.
 *
 * Fixes pinned here: colon-shortcut leaves parse inside `where` (same alias
 * map as everywhere: src → sourceIp); the consistency probe runs regardless of
 * presentation mode, with aggregate zeros carrying attached evidence, a loud
 * warning, `reliability: "unverified-zero"`, and NO no-result/low-risk
 * narrative; and generateExQL refuses a translation that dropped an explicit
 * IP/hash/CVE literal (the heuristic fallback builds the canonical pivot).
 *
 * Run: npx tsx tests/v72-ai-search-consistency.test.ts
 * (live half needs DATABASE_URL; see tests/_require-live-db.ts)
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { requireLiveDb } from "./_require-live-db";
// The route corpus (routes.ts + server/routes/*.ts), not routes.ts alone: the
// handlers this file pins can move to a split module without warning.
import { readRouteSource } from "./_route-source";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n=== source: the consistency probe is presentation-independent ===");
{
  const routes = readRouteSource();
  ok(!/result\.totalCount === 0 && !result\.aggregation && !result\.timechart && tenantId/.test(routes),
    "the old aggregate/timechart exclusion on the zero-result probe is gone");
  ok(routes.includes("aggregateFallbackEvidence") && routes.includes('"unverified-zero"'),
    "an aggregate zero with matching evidence carries attached evidence and reliability: unverified-zero");
  ok(routes.includes("query fault, NOT as an absence of activity"),
    "…and the narrative is replaced with a qualified statement — no synthesized no-result/low-risk conclusion");
  // The probe moved to server/searchConsistency.ts zeroResultPolicy (EXSIEM-110-R03).
  const probeIdx = readFileSync(join(ROOT, "server", "searchConsistency.ts"), "utf8").indexOf("servesFallback: !isAggregatePresentation");
  ok(probeIdx >= 0, "aggregates run the SAME probe (servesFallback off — their result shape is never silently replaced)");
}

console.log("\n=== source: the generator preserves explicit indicators ===");
{
  const gen = readFileSync(join(ROOT, "server", "exqlGenerator.ts"), "utf8");
  ok(/indicator preservation/i.test(gen) && /missing\.length > 0/.test(gen) && /return null;/.test(gen),
    "generateExQL refuses a translation that dropped an explicit IP/hash/CVE literal (falls back to the canonical heuristic pivot)");
}

if (!requireLiveDb("the where-clause colon shortcut and aggregate consistency behaviour")) {
  console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed (live half NOT VERIFIED)`);
  if (failed) failures.forEach((f) => console.log(`  • ${f}`));
  process.exit(failed === 0 ? 0 : 1);
}

const { sql } = await import("drizzle-orm");
const { db } = await import("../server/db");
const { executeExQL } = await import("../server/exqlEngine");

const T = "v72-search-tenant";
const IP = "198.51.100.44";
await db.execute(sql`INSERT INTO tenants (id,name,contact_email) VALUES (${T},${T},${T + "@local"}) ON CONFLICT (id) DO NOTHING`);
await db.execute(sql`DELETE FROM security_logs WHERE tenant_id=${T}`);
// The V72 fixture shape: eight SSH failed-password events from one source IP.
for (let i = 0; i < 8; i++) {
  await db.execute(sql`
    INSERT INTO security_logs (id, timestamp, source, level, message, source_ip, port, protocol, "user", category, tenant_id)
    VALUES (${`v72-ssh-${i}`}, NOW() - INTERVAL '1 hour', 'linux-auth-gateway', 'warn',
            ${`Failed password for invalid user admin from ${IP} port ${54822 + i} ssh2`},
            ${IP}, 22, 'ssh', 'admin', 'authentication', ${T})`);
}

console.log("\n=== live: manual control (must stay independent of AI availability) ===");
{
  const r = await executeExQL(`logs sourceIp:${IP} last 24h | head 50`, T);
  ok(r.success && r.totalCount === 8, `manual ExQL source-IP search finds the fixture (got ${r.totalCount}/8)`);
}

console.log("\n=== live: the colon shortcut now works INSIDE where ===");
{
  const a = await executeExQL(`logs last 24h | where src:${IP} | head 50`, T);
  ok(a.success && a.totalCount === 8, `\`where src:<ip>\` matches via the alias map (got ${a.totalCount}/8) — the leaf is no longer silently dropped`);
  const b = await executeExQL(`logs last 24h | where src:${IP} AND port:22 | head 50`, T);
  ok(b.success && b.totalCount === 8, `\`where src:<ip> AND port:22\` — both colon leaves parse (got ${b.totalCount}/8)`);
  const c = await executeExQL(`logs last 24h | where src:203.0.113.99 | head 50`, T);
  ok(c.success && c.totalCount === 0, "…and a non-matching colon leaf correctly excludes (the filter is real, not decorative)");
}

console.log("\n=== live: the exact V72 faulty aggregate, replayed ===");
{
  // Verbatim from the defect report (auth-source form retargeted to this
  // tenant's window). With the colon leaves parsing, the source-IP constraint
  // survives into the aggregate.
  const r = await executeExQL(`auth last 24h | where src:${IP} AND (action=fail OR message contains "Failed password" OR proto=ssh OR port:22) | count by user | sort count desc | head 50`, T);
  ok(r.success, "the V72 aggregate executes");
  const total = r.totalCount ?? 0;
  ok(total > 0, `the V72 aggregate now MATCHES the fixture (totalCount ${total}) — the false zero is gone at the query layer`);
}

await db.execute(sql`DELETE FROM security_logs WHERE tenant_id=${T}`);

console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); failures.forEach((f) => console.log(`  • ${f}`)); }
process.exit(failed === 0 ? 0 : 1);
