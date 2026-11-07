/**
 * V74-AI-001 — an AI investigation must reason about the OFFENSE's evidence.
 *
 * The v74 external validation investigated a high-severity
 * "Brute Force — 5 Failed Logins in 5 Minutes" offense carrying logCount 8 and
 * got back a report saying only a single failed attempt existed, with a
 * reassuring false-positive assessment. Nothing was wrong with the model. The
 * route built its prompt from
 *
 *     securityLogs WHERE tenantId = ? AND timestamp >= now() - 24h LIMIT 20
 *
 * and labelled the result "RELATED LOG EVENTS". That query does not mention the
 * offense. The eight linked events were older than the 24-hour window, so the
 * model was shown none of them — and was separately told "Alert Count: 1",
 * because the route passed `iocCount` (one IP) under that label while the
 * offense's own `logCount` said 8.
 *
 * Every number the analyst read was wrong, and the platform held the right ones
 * the whole time. This pins that it now reads them.
 *
 * Requires DATABASE_URL. Run: npx tsx tests/v74-offense-investigation-evidence.test.ts
 */
// The server pins its process to UTC before anything reads a clock
// (server/bootTimezone.ts, first import of server/index.ts). This file runs
// that server code in-process, so it pins the same clock first; without it
// the result depends on the host's zone, which production never runs in.
import "../server/bootTimezone";
process.env.NODE_ENV ||= "test";
process.env.SESSION_SECRET ||= "test-only-0123456789abcdef0123456789abcdef";
process.env.DATABASE_URL ||= "postgresql://postgres@127.0.0.1:5432/exsiem_test";
process.env.EXSIEM_OFFLINE ||= "true";

let pass = 0, fail = 0;
const fails: string[] = [];
const ok = (c: any, m: string) => {
  if (c) { pass++; console.log("  ✓ " + m); }
  else { fail++; fails.push(m); console.log("  ✗ FAIL: " + m); }
};

const HOUR = 60 * 60 * 1000;
const DAY = 24 * HOUR;

async function main() {
  // Dynamic import: a static one is hoisted above the env defaults above, and
  // server/db throws at module scope without DATABASE_URL.
  const { db } = await import("../server/db");
  const { sql } = await import("drizzle-orm");
  const { getOffenseInvestigationEvidence, detectEvidenceContradictions, EVIDENCE_SAMPLE_CAP } =
    await import("../server/offenseInvestigationEvidence");

  const stamp = Date.now();
  const tenantId = `v74-t-${stamp}`;
  const otherTenantId = `v74-o-${stamp}`;
  const created: string[] = [];

  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${tenantId}, ${"V74 Test"}, ${"v74@test.local"}) ON CONFLICT DO NOTHING`);
  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${otherTenantId}, ${"V74 Other"}, ${"v74o@test.local"}) ON CONFLICT DO NOTHING`);

  async function mkOffense(o: { id: string; title: string; tenant?: string; logCount?: number; iocCount?: number; firstSeen: Date; lastUpdated: Date }) {
    await db.execute(sql`
      INSERT INTO offenses (id, title, description, severity, category, source, tenant_id, log_count, ioc_count, first_seen, last_updated, created_at)
      VALUES (${o.id}, ${o.title}, ${"synthetic v74 fixture"}, ${"high"}, ${"unauthorized_access"}, ${"correlation"},
              ${o.tenant ?? tenantId}, ${o.logCount ?? 0}, ${o.iocCount ?? 0}, ${o.firstSeen}, ${o.lastUpdated}, ${o.firstSeen})`);
    created.push(o.id);
  }
  async function mkLog(id: string, at: Date, msg: string, ip: string, tenant = tenantId, user: string | null = null) {
    await db.execute(sql`
      INSERT INTO security_logs (id, timestamp, source, level, message, source_ip, "user", category, tenant_id)
      VALUES (${id}, ${at}, ${"sshd"}, ${"warn"}, ${msg}, ${ip}, ${user}, ${"authentication"}, ${tenant})`);
    return id;
  }
  async function link(logId: string, offenseId: string) {
    await db.execute(sql`INSERT INTO log_offense_mapping (log_id, offense_id, relevance, confidence) VALUES (${logId}, ${offenseId}, ${"primary"}, ${90}) ON CONFLICT DO NOTHING`);
  }
  async function loadOffense(id: string) {
    const r: any = await db.execute(sql`SELECT id, tenant_id AS "tenantId", ioc_count AS "iocCount", log_count AS "logCount", first_seen AS "firstSeen", last_updated AS "lastUpdated", created_at AS "createdAt" FROM offenses WHERE id = ${id}`);
    return (r.rows ?? r)[0];
  }

  try {
    // ── The exact v74 fixture: 8 linked SSH failures, all OLDER than 24 hours.
    const brute = `v74-off-brute-${stamp}`;
    const eventAt = new Date(Date.now() - 3 * DAY);
    await mkOffense({ id: brute, title: "Brute Force - 5 Failed Logins in 5 Minutes", logCount: 8, iocCount: 1, firstSeen: eventAt, lastUpdated: new Date(eventAt.getTime() + 5 * 60 * 1000) });
    for (let i = 0; i < 8; i++) {
      const lid = await mkLog(`v74-log-b${i}-${stamp}`, new Date(eventAt.getTime() + i * 30_000), "Failed password for root from 198.51.100.44 port 22 ssh2", "198.51.100.44");
      await link(lid, brute);
    }

    console.log("\n=== the v74 fixture: eight linked events, three days old ===");
    {
      const e = await getOffenseInvestigationEvidence(await loadOffense(brute));
      ok(e.evidenceMode === "linked", `evidence comes from the offense's own links, not a time window (mode=${e.evidenceMode})`);
      ok(e.eventCount === 8, `the event count is EIGHT — the number the platform holds (got ${e.eventCount})`);
      ok(e.sampledEventCount === 8, `all eight reach the prompt (got ${e.sampledEventCount})`);
      ok(e.rows.every((r) => (r.message || "").includes("Failed password")), "every sampled row is one of the offense's own events");
      // The defect in one assertion: the old query would have returned nothing here.
      ok(e.rows.length > 0, "evidence older than 24 hours is NOT lost — the wall clock does not bound a linked lookup");
    }

    console.log("\n=== the counts are distinct and correctly named ===");
    {
      const e = await getOffenseInvestigationEvidence(await loadOffense(brute));
      ok(e.iocCount === 1, `iocCount is the indicator count, and it is 1 (got ${e.iocCount})`);
      ok(e.eventCount === 8, `eventCount is the event count, and it is 8 (got ${e.eventCount})`);
      ok(e.eventCount !== e.iocCount, "the two are never the same value by construction — the v74 report was handed iocCount labelled as the alert count");
    }

    console.log("\n=== one offense never sees another's evidence ===");
    {
      const other = `v74-off-other-${stamp}`;
      const otherAt = new Date(Date.now() - 3 * DAY + 60_000);
      await mkOffense({ id: other, title: "Port Scan Detected", logCount: 3, iocCount: 1, firstSeen: otherAt, lastUpdated: otherAt });
      for (let i = 0; i < 3; i++) {
        const lid = await mkLog(`v74-log-o${i}-${stamp}`, new Date(otherAt.getTime() + i * 1000), "SYN scan from 203.0.113.9", "203.0.113.9");
        await link(lid, other);
      }
      const a = await getOffenseInvestigationEvidence(await loadOffense(brute));
      const b = await getOffenseInvestigationEvidence(await loadOffense(other));
      ok(a.eventCount === 8 && b.eventCount === 3, `each offense reports its OWN count (${a.eventCount} / ${b.eventCount})`);
      ok(a.rows.every((r) => r.sourceIp === "198.51.100.44"), "the brute-force investigation contains no port-scan events");
      ok(b.rows.every((r) => r.sourceIp === "203.0.113.9"), "the port-scan investigation contains no brute-force events");
      // Two simultaneous offenses in one tenant is exactly the contamination the
      // old tenant-wide sample guaranteed.
      ok(!a.rows.some((r) => (r.message || "").includes("SYN scan")), "a tenant-wide sample would have mixed them; a linked lookup cannot");
    }

    console.log("\n=== an offense with no links falls back to its OWN entities and OWN window ===");
    {
      const fb = `v74-off-fallback-${stamp}`;
      const fbAt = new Date(Date.now() - 5 * DAY);
      await mkOffense({ id: fb, title: "Suspicious Logins", logCount: 0, iocCount: 1, firstSeen: fbAt, lastUpdated: new Date(fbAt.getTime() + 10 * 60 * 1000) });
      await db.execute(sql`INSERT INTO offense_artifacts (offense_id, artifact_type, value, source, tenant_id) VALUES (${fb}, ${"ip_address"}, ${"192.0.2.77"}, ${"test"}, ${tenantId})`);
      for (let i = 0; i < 4; i++) await mkLog(`v74-log-f${i}-${stamp}`, new Date(fbAt.getTime() + i * 60_000), "Accepted password from 192.0.2.77", "192.0.2.77");
      // Noise inside the SAME window from a DIFFERENT ip — must not be included.
      await mkLog(`v74-log-noise-${stamp}`, new Date(fbAt.getTime() + 120_000), "unrelated traffic", "198.18.0.1");

      const e = await getOffenseInvestigationEvidence(await loadOffense(fb));
      ok(e.evidenceMode === "entity_fallback", `no links → deliberate entity fallback, named as such (mode=${e.evidenceMode})`);
      ok(e.eventCount === 4, `it finds the four events matching the offense's own indicator (got ${e.eventCount})`);
      ok(e.rows.every((r) => r.sourceIp === "192.0.2.77"), "and only those — same-window traffic from another IP is not this offense's evidence");
      ok(!!e.evidenceWindow, "the window it used is reported, not left implicit");
      ok(e.selector.includes("192.0.2.77"), `the selector states the entities it matched (${e.selector})`);
      // Five days old: a wall-clock window of any fixed size would eventually miss it.
      ok(e.rows.length > 0, "a five-day-old offense still finds its own evidence — the window is the OFFENSE's, not the clock's");
    }

    console.log("\n=== an offense with nothing says so, rather than borrowing traffic ===");
    {
      const empty = `v74-off-empty-${stamp}`;
      const at = new Date(Date.now() - 2 * HOUR);
      await mkOffense({ id: empty, title: "Manual Offense", logCount: 0, iocCount: 0, firstSeen: at, lastUpdated: at });
      // The tenant HAS recent logs (the noise row above plus these) — the old
      // query would have handed them over as "RELATED LOG EVENTS".
      await mkLog(`v74-log-recent-${stamp}`, new Date(), "totally unrelated recent event", "198.18.0.2");

      const e = await getOffenseInvestigationEvidence(await loadOffense(empty));
      ok(e.evidenceMode === "insufficient", `mode is insufficient (got ${e.evidenceMode})`);
      ok(e.eventCount === 0 && e.rows.length === 0, "no rows and a zero count — an empty set is reported as empty");
      ok(!e.rows.some((r) => (r.message || "").includes("unrelated recent")), "recent tenant traffic is NEVER substituted for the offense's evidence");
    }

    console.log("\n=== the sample is capped, but the count never is ===");
    {
      const big = `v74-off-big-${stamp}`;
      const at = new Date(Date.now() - 2 * DAY);
      const n = EVIDENCE_SAMPLE_CAP + 17;
      await mkOffense({ id: big, title: "Noisy Offense", logCount: n, iocCount: 2, firstSeen: at, lastUpdated: at });
      for (let i = 0; i < n; i++) {
        const lid = await mkLog(`v74-log-g${i}-${stamp}`, new Date(at.getTime() + i * 1000), `event ${i}`, "198.51.100.99");
        await link(lid, big);
      }
      const e = await getOffenseInvestigationEvidence(await loadOffense(big));
      ok(e.eventCount === n, `the aggregate reports every event (${e.eventCount} of ${n})`);
      ok(e.sampledEventCount === EVIDENCE_SAMPLE_CAP, `the prompt sample is capped at ${EVIDENCE_SAMPLE_CAP} (got ${e.sampledEventCount})`);
      ok(e.sampledEventCount < e.eventCount, "and the two are reported separately, so a capped sample can never read as the whole");
    }

    console.log("\n=== a narrative that contradicts its evidence is flagged ===");
    {
      // The v74 sentence, verbatim in shape.
      const w = detectEvidenceContradictions("The SIEM data shows only one failed attempt from this source, suggesting a likely false positive.", 8);
      ok(w.length > 0, "\"only one failed attempt\" against 8 events is flagged");
      ok(w[0].includes("8"), `and the warning states the real count (${w[0].slice(0, 60)}…)`);
      ok(detectEvidenceContradictions("A single login event is present.", 8).length > 0, "\"a single ... event\" is flagged");
      ok(detectEvidenceContradictions("Just two events were recorded.", 8).length > 0, "\"just two events\" against 8 is flagged");
      ok(detectEvidenceContradictions("Three events are present.", 8).length > 0, "\"three events are present\" against 8 is flagged");

      // …and it must not cry wolf.
      ok(detectEvidenceContradictions("Eight failed attempts were observed from 198.51.100.44.", 8).length === 0, "an ACCURATE narrative is not flagged");
      ok(detectEvidenceContradictions("There were 12 failed attempts in total.", 8).length === 0, "a count LARGER than the evidence is not flagged as an under-count");
      ok(detectEvidenceContradictions("only one failed attempt", 1).length === 0, "a genuine single-event offense is not flagged");
      ok(detectEvidenceContradictions("Only one host was affected.", 8).length === 0, "an unrelated 'only one' (hosts, not events) is not flagged");
      ok(detectEvidenceContradictions("", 8).length === 0, "an empty narrative produces no warning");
    }
  } finally {
    await db.execute(sql`DELETE FROM log_offense_mapping WHERE offense_id LIKE ${`v74-off-%${stamp}`}`);
    await db.execute(sql`DELETE FROM offense_artifacts WHERE offense_id LIKE ${`v74-off-%${stamp}`}`);
    await db.execute(sql`DELETE FROM offenses WHERE id LIKE ${`v74-off-%${stamp}`}`);
    await db.execute(sql`DELETE FROM security_logs WHERE id LIKE ${`v74-log-%${stamp}`}`);
    await db.execute(sql`DELETE FROM tenants WHERE id IN (${tenantId}, ${otherTenantId})`);
  }

  console.log(`\n${pass} passed, ${fail} failed`);
  if (fail > 0) console.log("\nFailures:\n  - " + fails.join("\n  - "));
  // Explicit: the pg pool keeps the event loop alive, so a green run would
  // otherwise hang forever instead of reporting success.
  process.exit(fail > 0 ? 1 : 0);
}

main().catch((e) => { console.error(e); process.exit(1); });
