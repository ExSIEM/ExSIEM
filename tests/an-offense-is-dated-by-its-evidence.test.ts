/** ExSIEM — release regression test. */
/**
 * An offense is dated by when its events happened, and following it into Log
 * Search opens on that span.
 *
 * Found on a 90-day replay. An offense's first_seen was its alert's creation
 * time — the moment the events ARRIVED. For live traffic the two are seconds
 * apart; for logs that arrive late (a source that was offline, a collector
 * draining its spool, a backfill) the offense said the attack began today while
 * its evidence was weeks old. And the page's "search the logs for this address"
 * link carried no window at all, so Log Search ran its default — the last 24
 * hours — and an analyst who opened a three-week-old offense and clicked its
 * attacker was told there was nothing.
 *
 *   npx tsx tests/an-offense-is-dated-by-its-evidence.test.ts
 */
import { readFileSync } from "node:fs";
import { randomUUID } from "node:crypto";
import { evidenceSpan, logSearchHref } from "../client/src/lib/observables";
import { requireLiveDb } from "./_require-live-db";

let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ ${m}`); } };

console.log("\n1. the span an offense's evidence covers");
{
  const s = evidenceSpan("2026-11-24T22:20:02.467Z", "2026-12-23T17:50:17.130Z");
  ok(s?.from === "2026-11-24T21:20:02.467Z" && s?.to === "2026-12-23T18:50:17.130Z", `an hour either side of first seen … last updated  [${s?.from} → ${s?.to}]`);
  const one = evidenceSpan("2026-11-24T22:20:02.000Z", null);
  ok(one?.from === "2026-11-24T21:20:02.000Z" && one?.to === "2026-11-24T23:20:02.000Z", "with no last-updated time the span is around first seen");
  const backwards = evidenceSpan("2026-11-24T22:00:00Z", "2026-11-01T00:00:00Z");
  ok(backwards !== null && backwards.to > backwards.from, "a last-updated time before first seen never makes an inverted span");
  ok(evidenceSpan(null, "2026-11-24T22:00:00Z") === null && evidenceSpan("not a date") === null, "no usable start, no span");
  ok(evidenceSpan(new Date("2026-11-24T22:20:02Z"), new Date("2026-11-25T22:20:02Z"))?.to === "2026-11-25T23:20:02.000Z", "Date objects are accepted too");
}

console.log("\n2. the link into Log Search");
{
  const span = evidenceSpan("2026-11-24T22:20:02.467Z", "2026-12-23T17:50:17.130Z");
  const href = logSearchHref("203.0.113.6", null, span);
  const u = new URL(href, "http://x");
  ok(u.pathname === "/log-search" && u.searchParams.get("q") === "203.0.113.6", "names the value");
  ok(u.searchParams.get("range") === "custom", `asks for a custom range, not the 24-hour default  [range=${u.searchParams.get("range")}]`);
  ok(u.searchParams.get("from") === span!.from && u.searchParams.get("to") === span!.to, "carries both bounds");
  ok(logSearchHref("203.0.113.6") === "/log-search?q=203.0.113.6", "with no span the link is what it always was");
  ok(logSearchHref("a b", "case-1") === "/log-search?q=a%20b&case=case-1", "…including the case it came from");
  const both = new URL(logSearchHref("x", "c1", span), "http://x");
  ok(both.searchParams.get("case") === "c1" && both.searchParams.get("range") === "custom", "a case and a span travel together");
}

console.log("\n3. the offense page passes its span to every link that searches the logs");
{
  const page = readFileSync("client/src/pages/offense-detail.tsx", "utf8");
  const bare = [...page.matchAll(/logSearchHref\(([^)]*)\)/g)].map((m) => m[1]).filter((args) => !/span|evidenceSpan/.test(args));
  ok(bare.length === 0, `no logSearchHref call on the page is left without a window  [${bare.join(" | ") || "none"}]`);
  ok(/<ObservablePivots[\s\S]{0,400}span=\{evidenceSpan\(offense\.firstSeen, offense\.lastUpdated\)\}/.test(page), "the observables panel is given the offense's span");
  ok(/<IOCEnrichment artifacts=\{artifacts\} span=\{evidenceSpan\(offense\.firstSeen, offense\.lastUpdated\)\} \/>/.test(page), "so is the indicator list");
  const pivots = readFileSync("client/src/components/ObservablePivots.tsx", "utf8");
  ok(/logSearchHref\(o\.value, caseId, span\)/.test(pivots), "and the panel uses it");
}

console.log("\n4. mapping a log pulls first_seen back to the event's own time");
if (requireLiveDb("an-offense-is-dated-by-its-evidence")) {
  const pg = (await import("pg")).default;
  const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL, max: 2 });
  const { recordOffenseLogMappings } = await import("../server/offenseEvidence");
  const S = randomUUID().slice(0, 8);
  const tenant = `dated-${S}`;
  const offense = randomUUID();
  const [old1, old2, recent] = [randomUUID(), randomUUID(), randomUUID()];
  const arrived = new Date();
  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenant, `dated-${S}`, `d-${S}@example.test`]);
    await pool.query(
      `INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message) VALUES
        ($1,$4,'2026-10-11T10:19:05Z','linux-auth','warn','authentication','Failed password for root from 203.0.113.2'),
        ($2,$4,'2026-10-11T10:18:47Z','linux-auth','warn','authentication','Failed password for admin from 203.0.113.2'),
        ($3,$4,$5,'linux-auth','info','authentication','Accepted password for root from 203.0.113.2')`,
      [old1, old2, recent, tenant, arrived.toISOString()]);
    await pool.query(
      `INSERT INTO offenses (id, tenant_id, title, description, severity, status, category, source, risk_score, first_seen, log_count)
       VALUES ($1,$2,'Auto: Brute force','d','high','open','credential_access','correlation',70,$3,0)`,
      [offense, tenant, arrived.toISOString()]);
    const read = async () => (await pool.query(`SELECT first_seen, log_count, created_at FROM offenses WHERE id = $1`, [offense])).rows[0];
    const utc = (d: Date) => new Date(Date.UTC(d.getFullYear(), d.getMonth(), d.getDate(), d.getHours(), d.getMinutes(), d.getSeconds())).toISOString();

    ok(await recordOffenseLogMappings([old1], offense) === 1, "one old log is mapped");
    let row = await read();
    ok(utc(row.first_seen) === "2026-10-11T10:19:05.000Z", `first_seen is that event's time, not the arrival  [${utc(row.first_seen)}]`);
    ok(Number(row.log_count) === 1, "log_count counts it once");

    ok(await recordOffenseLogMappings([old2, recent], offense) === 2, "an earlier log and today's log are mapped together");
    row = await read();
    ok(utc(row.first_seen) === "2026-10-11T10:18:47.000Z", `first_seen moves back to the earlier event  [${utc(row.first_seen)}]`);
    ok(Number(row.log_count) === 3, `log_count is three  [${row.log_count}]`);

    ok(await recordOffenseLogMappings([old1, recent], offense) === 0, "mapping the same logs again inserts nothing");
    row = await read();
    ok(utc(row.first_seen) === "2026-10-11T10:18:47.000Z" && Number(row.log_count) === 3, "…and changes neither the date nor the count");

    // A later event never pushes first_seen forward.
    const later = randomUUID();
    await pool.query(`INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message) VALUES ($1,$2,now(),'linux-auth','info','authentication','x')`, [later, tenant]);
    await recordOffenseLogMappings([later], offense);
    row = await read();
    ok(utc(row.first_seen) === "2026-10-11T10:18:47.000Z", "a newer event leaves first_seen where it was");
    ok(new Date(row.created_at).getTime() >= arrived.getTime() - 5000, "created_at — what the SLA clock runs from — is still when the offense was opened");
  } finally {
    await pool.query(`DELETE FROM log_offense_mapping WHERE offense_id = $1`, [offense]).catch(() => {});
    await pool.query(`DELETE FROM offenses WHERE id = $1`, [offense]).catch(() => {});
    await pool.query(`DELETE FROM security_logs WHERE tenant_id = $1`, [tenant]).catch(() => {});
    await pool.query(`DELETE FROM tenants WHERE id = $1`, [tenant]).catch(() => {});
    await pool.end();
  }
}

console.log(`\n${failed === 0 ? "✅" : "❌"} an-offense-is-dated-by-its-evidence: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
