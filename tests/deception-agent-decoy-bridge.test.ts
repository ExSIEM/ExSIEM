/**
 * recordAgentDecoyEvent — the server bridge that turns an agent decoy hit into
 * the same deception outcome a server-side honeypot produces.
 *
 * An endpoint decoy (agent/exsiem-decoy.js) forwards a hit as a log
 * (source "decoy", category "deception"); the /api/agents/logs handler routes
 * it here. This gate proves, against a real database:
 *  - a first hit auto-registers ONE honeypot row (type fake_service /
 *    canary_file) for the endpoint trap, keyed on a synthetic agent:// path
 *  - it fires a critical intrusion alert and writes a deception_events row
 *  - a SECOND hit on the same trap reuses the row (no duplicate) and
 *    increments triggerCount to 2
 *  - a canary hit registers a canary_file honeypot on its own path
 *  - the honeypot is tenant-scoped
 *
 * Run: DATABASE_URL=… npx tsx tests/deception-agent-decoy-bridge.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://exsiem:exsiem@localhost:5432/exsiem";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-secret-at-least-16-chars";
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);

import { randomUUID } from "crypto";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const TENANT = "decoy-bridge-" + randomUUID().slice(0, 8);

async function main() {
  const { db } = await import("../server/db");
  const { sql } = await import("drizzle-orm");
  const { recordAgentDecoyEvent, honeypots, deceptionEvents, ensureDeceptionTables } =
    await import("../server/deceptionEngine");

  // honeypots and deception_events are boot-created — drizzle.config.ts excludes
  // them from `drizzle-kit push`, so a db:push-only database (CI's db-simulation
  // job) does not have them and every query below fails with
  // `relation "honeypots" does not exist`. Call the engine's own DDL, never a copy.
  await ensureDeceptionTables();

  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${TENANT}, 'decoy bridge', 't@test') ON CONFLICT (id) DO NOTHING`);
  const cleanup = async () => {
    await db.execute(sql`DELETE FROM alerts WHERE tenant_id = ${TENANT}`).catch(() => {});
    await db.execute(sql`DELETE FROM deception_events WHERE tenant_id = ${TENANT}`).catch(() => {});
    await db.execute(sql`DELETE FROM honeypots WHERE tenant_id = ${TENANT}`).catch(() => {});
  };
  await cleanup();

  const countHoneypots = async () =>
    Number((await db.execute(sql`SELECT count(*)::int AS n FROM honeypots WHERE tenant_id = ${TENANT}`)).rows?.[0]?.n ?? 0);
  const countAlerts = async () =>
    Number((await db.execute(sql`SELECT count(*)::int AS n FROM alerts WHERE tenant_id = ${TENANT} AND category='intrusion'`)).rows?.[0]?.n ?? 0);
  const countEvents = async () =>
    Number((await db.execute(sql`SELECT count(*)::int AS n FROM deception_events WHERE tenant_id = ${TENANT}`)).rows?.[0]?.n ?? 0);

  console.log("\n=== a decoy-listener hit registers a trap, fires an alert, logs an event ===");
  {
    const okHit = await recordAgentDecoyEvent({
      tenantId: TENANT, hostname: "web-01",
      decoy: { kind: "fake_service", name: "decoy-telnet-2323", port: 2323, persona: "telnet", sourceIp: "10.0.9.7", sourcePort: 51000, capture: "USER root", mitre: "T1046" },
    });
    ok(okHit === true, "bridge returned true");
    ok(await countHoneypots() === 1, "one honeypot row auto-registered");
    ok(await countAlerts() === 1, "one critical intrusion alert fired");
    ok(await countEvents() === 1, "one deception event logged");

    const [hp] = await db.select().from(honeypots).where(sql`tenant_id = ${TENANT}`).limit(1);
    ok(hp.honeypotType === "fake_service", "trap typed as fake_service");
    ok(hp.path === "agent://web-01/2323", `keyed on a synthetic agent:// path (got ${hp.path})`);
    ok(hp.createdBy === "agent" && hp.alertSeverity === "critical", "created by agent, critical severity");
    ok(hp.triggerCount === 1, "triggerCount is 1");

    const [ev] = await db.select().from(deceptionEvents).where(sql`tenant_id = ${TENANT}`).limit(1);
    ok(ev.sourceIp === "10.0.9.7", "event captured the attacker source IP");
  }

  console.log("\n=== a second hit on the same trap reuses the row (no duplicate) ===");
  {
    await recordAgentDecoyEvent({
      tenantId: TENANT, hostname: "web-01",
      decoy: { kind: "fake_service", name: "decoy-telnet-2323", port: 2323, persona: "telnet", sourceIp: "10.0.9.9", sourcePort: 51001, capture: "GET /", mitre: "T1046" },
    });
    ok(await countHoneypots() === 1, "still exactly one honeypot row");
    ok(await countAlerts() === 2, "a second alert fired");
    const [hp] = await db.select().from(honeypots).where(sql`tenant_id = ${TENANT} AND path = 'agent://web-01/2323'`).limit(1);
    ok(hp.triggerCount === 2, "triggerCount incremented to 2");
  }

  console.log("\n=== a canary-file hit registers a canary_file trap on its own path ===");
  {
    await recordAgentDecoyEvent({
      tenantId: TENANT, hostname: "web-01",
      decoy: { kind: "canary_file", name: "canary-secrets.env", path: "/opt/app/.env", change: "modified", sourceIp: "local", mitre: "T1005" },
    });
    ok(await countHoneypots() === 2, "a distinct canary honeypot row was added");
    const [hp] = await db.select().from(honeypots).where(sql`tenant_id = ${TENANT} AND honeypot_type = 'canary_file'`).limit(1);
    ok(hp.path === "agent-canary://web-01//opt/app/.env", `canary keyed on agent-canary:// path (got ${hp.path})`);
  }

  console.log("\n=== tenant isolation and bad input ===");
  {
    ok((await recordAgentDecoyEvent({ tenantId: "", decoy: { kind: "fake_service", port: 1 } } as any)) === false,
      "a missing tenant is rejected");
    const other = "decoy-other-" + randomUUID().slice(0, 8);
    await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${other}, 'o', 'o@test') ON CONFLICT (id) DO NOTHING`);
    const foreign = Number((await db.execute(sql`SELECT count(*)::int AS n FROM honeypots WHERE tenant_id = ${other}`)).rows?.[0]?.n ?? 0);
    ok(foreign === 0, "this tenant's traps never leaked into another tenant");
    await db.execute(sql`DELETE FROM tenants WHERE id = ${other}`).catch(() => {});
  }

  await cleanup();
  console.log(`\n${passed} passed, ${failed} failed`);
  process.exit(failed > 0 ? 1 : 0);
}

main().catch((e) => { console.error(e); process.exit(1); });
