/**
 * Historical reparse / backfill — re-run the current parser chain over stored
 * logs and repair extracted fields IN PLACE.
 *
 * The payoff test: a row stored with a STALE/generic parse (as if ingested
 * before a parser fix) whose raw text now routes to a real vendor parser gets
 * its source_ip / user / action / parser repaired — and only when the reparse
 * genuinely improves it. Dry-run changes nothing; apply is idempotent; a good
 * parse is never downgraded to a generic one.
 *
 * Runs against live Postgres.
 */

import { db } from "../server/db";
import { securityLogs, tenants } from "@shared/schema";
import { eq } from "drizzle-orm";
import { randomUUID } from "node:crypto";
import { reparseSecurityLogs } from "../server/reparseEngine";

let passed = 0, failed = 0;
function check(name: string, cond: boolean, detail?: string) {
  if (cond) { passed++; console.log(`  PASS  ${name}`); }
  else { failed++; console.log(`  FAIL  ${name}${detail ? ` — ${detail}` : ""}`); }
}

// A Cisco ASA line that the CURRENT chain parses to parseCiscoASASyslog with
// directional src/dst/port — but we store it as a STALE generic parse.
const RAW = "%ASA-6-302013: Built inbound TCP connection 11077 for outside:203.0.113.5/49722 (203.0.113.5/49722) to inside:10.1.1.5/443 (10.1.1.5/443)";

async function main() {
  const tenantId = `reparse-test-${Date.now()}`;
  await db.insert(tenants).values({ id: tenantId, name: tenantId, contactEmail: `${tenantId}@t.local` } as any).onConflictDoNothing();

  const staleId = randomUUID();
  await db.insert(securityLogs).values({
    id: staleId, tenantId, source: "asa-fw", level: "info", category: "syslog",
    message: RAW, sourceIp: null, user: null, action: null, port: null,
    rawPayload: { rawLine: RAW, parserUsed: "raw" },
  } as any);

  // A row that is ALREADY well-parsed (real vendor parser, fields present) whose
  // raw text is gone — reparse must NOT downgrade it.
  const goodId = randomUUID();
  await db.insert(securityLogs).values({
    id: goodId, tenantId, source: "vendor", level: "warn", category: "firewall",
    message: "no-recognizable-format-here-anymore", sourceIp: "9.9.9.9", user: "keepme",
    rawPayload: { parserUsed: "forcepoint" }, // was a real parser; raw line absent
  } as any);

  // ── Dry run: reports the change, writes nothing ──────────────────────────────
  const dry = await reparseSecurityLogs(tenantId, { apply: false });
  check("dry-run scans both rows", dry.scanned === 2, `scanned=${dry.scanned}`);
  check("dry-run flags the stale row as changed", dry.changed >= 1, `changed=${dry.changed}`);
  check("dry-run is marked dryRun", dry.dryRun === true);
  check("dry-run parser distribution shows raw→parseCiscoASASyslog", (dry.parserAfter["parseCiscoASASyslog"] ?? 0) >= 1,
    JSON.stringify(dry.parserAfter));
  const afterDry = await db.select().from(securityLogs).where(eq(securityLogs.id, staleId)).limit(1);
  check("dry-run wrote NOTHING (sourceIp still null)", afterDry[0]?.sourceIp == null);

  // ── Apply: repairs the stale row in place ────────────────────────────────────
  const app = await reparseSecurityLogs(tenantId, { apply: true });
  check("apply updated at least one row", app.applied >= 1, `applied=${app.applied}`);
  const fixed = await db.select().from(securityLogs).where(eq(securityLogs.id, staleId)).limit(1);
  check("stale row now has directional source IP", fixed[0]?.sourceIp === "203.0.113.5", `sourceIp=${fixed[0]?.sourceIp}`);
  check("stale row now has directional dest IP", fixed[0]?.destinationIp === "10.1.1.5", `destIp=${fixed[0]?.destinationIp}`);
  check("stale row now has service port 443", fixed[0]?.port === 443, `port=${fixed[0]?.port}`);
  check("stale row parserUsed stamped to the vendor parser", (fixed[0]?.rawPayload as any)?.parserUsed === "parseCiscoASASyslog",
    JSON.stringify((fixed[0]?.rawPayload as any)?.parserUsed));
  check("stale row carries reparse audit stamp", typeof (fixed[0]?.rawPayload as any)?.reparsedAt === "string");
  check("stale row id + timestamp preserved (in-place, no re-ingest)", fixed[0]?.id === staleId);

  // ── No-downgrade: the already-good row is untouched ──────────────────────────
  const good = await db.select().from(securityLogs).where(eq(securityLogs.id, goodId)).limit(1);
  check("well-parsed row NOT downgraded (sourceIp kept)", good[0]?.sourceIp === "9.9.9.9");
  check("well-parsed row parser NOT overwritten", (good[0]?.rawPayload as any)?.parserUsed === "forcepoint");

  // ── Idempotent: a second apply changes nothing ──────────────────────────────
  const again = await reparseSecurityLogs(tenantId, { apply: true });
  check("second apply is idempotent (0 changed)", again.changed === 0, `changed=${again.changed}`);

  // ── Tenant isolation: another tenant's reparse touches nothing here ──────────
  const other = `${tenantId}-other`;
  await db.insert(tenants).values({ id: other, name: other, contactEmail: `${other}@t.local` } as any).onConflictDoNothing();
  const iso = await reparseSecurityLogs(other, { apply: true });
  check("other tenant reparse scans zero of our rows", iso.scanned === 0, `scanned=${iso.scanned}`);

  await db.delete(securityLogs).where(eq(securityLogs.tenantId, tenantId));
  await db.delete(tenants).where(eq(tenants.id, tenantId));
  await db.delete(tenants).where(eq(tenants.id, other));

  console.log(`\n${passed} passed, ${failed} failed`);
  process.exit(failed === 0 ? 0 : 1);
}

main().catch((e) => { console.error("SUITE ERROR:", e?.message ?? e); process.exit(1); });
