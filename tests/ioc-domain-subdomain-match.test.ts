/**
 * Live IOC matcher — subdomain coverage for Domain IOCs.
 *
 * DEFECT: the real-time matcher in processFlushBatch did an EXACT Map.get on each
 * extracted host (`lookupIoc(tenantId, dom)`), so a Domain IOC `evilcorp.com`
 * never matched a log mentioning a subdomain such as `c2.evilcorp.com` — an
 * attacker beaconing to any subdomain of a known-bad zone produced no live alert
 * and no detection_count bump, even though the threatIntelHub backfill matcher
 * (domainBoundaryMatch) already treats a label-aligned dotted suffix as a match.
 *
 * matchDomainIocs now walks parent suffixes (label-aligned, >= 2 labels), so a
 * subdomain host matches its parent-zone IOC, while a look-alike (`notevilcorp.com`)
 * and a suffix-injection (`evilcorp.com.attacker.net`) do NOT. This drives the
 * REAL cache builder, the REAL matcher, and REAL fireIocAlert bookkeeping.
 *
 * Requires DATABASE_URL. Run:  DATABASE_URL=... npx tsx tests/ioc-domain-subdomain-match.test.ts
 */
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(48);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

import { db } from "../server/db";
import { __setIocCacheForTests, matchDomainIocs, fireIocAlert } from "../server/realtimePipeline";
import { sql } from "drizzle-orm";
import { purgeTenantVia } from "./_tenant-cleanup";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }
const sleep = (ms: number) => new Promise(r => setTimeout(r, ms));

const T = "ioc-subdom-tenant";
const OTHER = "ioc-subdom-other";
const IOC = "evilcorp.com";               // the known-bad ZONE
const SUB = "c2.evilcorp.com";            // an attacker subdomain within it
const DEEP = "a.b.login.evilcorp.com";    // a deep subdomain
const LOOKALIKE = "notevilcorp.com";      // must NOT match (label-aligned)
const INJECT = "evilcorp.com.attacker.net"; // must NOT match (suffix injection)

async function detCount(tenant: string, value: string): Promise<number> {
  const r: any = await db.execute(sql`SELECT detection_count n FROM ioc_entries WHERE tenant_id = ${tenant} AND value = ${value}`);
  return Number((r.rows ?? r)[0]?.n ?? -1);
}
async function alertTitles(tenant: string): Promise<string[]> {
  const r: any = await db.execute(sql`SELECT title FROM alerts WHERE tenant_id = ${tenant}`);
  return (r.rows ?? r).map((x: any) => x.title as string);
}

async function main() {
  if (!process.env.DATABASE_URL) { console.log("⚠️  DATABASE_URL not set — skipping."); return; }

  // ── Matcher semantics (pure, against the real cache index) ──────────────────
  __setIocCacheForTests([
    { tenantId: T, type: "Domain", value: IOC, threatLevel: "high", description: "known-bad zone" },
  ]);

  const exact = matchDomainIocs(T, { message: `dns query for ${IOC}` });
  ok(!!exact && exact.ioc.value === IOC && exact.hitValue === IOC, "exact host still matches the Domain IOC");

  const sub = matchDomainIocs(T, { message: `beacon to https://${SUB}/gate.php` });
  ok(!!sub && sub.ioc.value === IOC, "a SUBDOMAIN of the IOC zone matches its parent Domain IOC (the defect)");
  ok(!!sub && sub.hitValue === SUB, "the alert is attributed to the host as it appeared in the log (the subdomain)");

  const deep = matchDomainIocs(T, { message: `TLS SNI ${DEEP}` });
  ok(!!deep && deep.ioc.value === IOC && deep.hitValue === DEEP, "a DEEP subdomain also matches the parent zone");

  ok(matchDomainIocs(T, { message: `visit ${LOOKALIKE} today` }) === null, "a look-alike (notevilcorp.com) does NOT match — label-aligned, not raw substring");
  ok(matchDomainIocs(T, { message: `host ${INJECT} here` }) === null, "suffix-injection (evilcorp.com.attacker.net) does NOT match");
  ok(matchDomainIocs(T, { message: "nothing bad here at all" }) === null, "benign log yields no domain hit");

  // Tenant isolation: OTHER tenant's identical log must not match T's IOC.
  ok(matchDomainIocs(OTHER, { message: `beacon to ${SUB}` }) === null, "another tenant does NOT match this tenant's Domain IOC (tenant-scoped)");

  // ── DB bookkeeping: a subdomain hit bumps the PARENT indicator's counter ────
  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${T}, ${T}, ${T + "@local"}) ON CONFLICT (id) DO NOTHING`);
  await db.execute(sql`DELETE FROM alerts WHERE tenant_id = ${T}`);
  await db.execute(sql`DELETE FROM ioc_entries WHERE tenant_id = ${T}`);
  await db.execute(sql`INSERT INTO ioc_entries (tenant_id, source, type, value, threat_level, description, is_active, detection_count)
    VALUES (${T}, 'test', 'Domain', ${IOC}, 'high', 'subdomain-match regression', true, 0)`);

  const log: any = { tenantId: T, source: "dns", message: `client 10.0.0.5 resolved ${SUB}`, timestamp: new Date() };
  const hit = matchDomainIocs(T, log);
  ok(!!hit, "live-path matcher returns a hit for the subdomain log");
  if (hit) fireIocAlert(log, T, hit.hitValue, "Domain", hit.ioc);

  let c = 0;
  for (let i = 0; i < 60 && c < 1; i++) { await sleep(50); c = await detCount(T, IOC); }
  ok(c === 1, `subdomain hit bumps the PARENT Domain IOC detection_count to 1 (got ${c})`);

  let titles: string[] = [];
  for (let i = 0; i < 60 && !titles.includes(`IOC Match: ${SUB}`); i++) { await sleep(50); titles = await alertTitles(T); }
  ok(titles.includes(`IOC Match: ${SUB}`), "an alert is raised, titled with the subdomain host that appeared in the log");

  await db.execute(sql`DELETE FROM alerts WHERE tenant_id = ${T}`);
  await db.execute(sql`DELETE FROM ioc_entries WHERE tenant_id = ${T}`);
}

main().then(async () => {
  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  IOC domain subdomain-match: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  // Own the cleanup: the tenant row and every per-tenant row its creation seeded
  // (tools/run-tests.cjs named this file as leaving its tenant behind).
  await purgeTenantVia((stmt) => db.execute(sql.raw(stmt)), T);
  if (failed > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
  console.log("✅ Domain IOCs now match their subdomains live — no zone-wide C2 blind spot!");
  process.exit(0);
}).catch((e) => { console.error("crash:", e); process.exit(2); });
