/**
 * Live-Postgres regression for deferred item #232: "escalate and close" spawned
 * a phantom open/SLA case. A single offense PATCH can raise severity to
 * high/critical AND settle the offense (closed / resolved / false_positive) in
 * the same request; autoCreateCaseForOffense runs AFTER the update lands, and
 * used to create a status:"open" case with a live SLA deadline for an incident
 * nobody is working — it sat in the open queue forever and was guaranteed to
 * flip slaBreached. The case must instead be born CLOSED for a settled offense
 * (closedAt stamped, NO SLA deadline, resolution notes explaining why),
 * preserving the audit artifact, while an ACTIVE offense still gets the normal
 * open, SLA-bound case.
 *
 * Requires DATABASE_URL. Run:  DATABASE_URL=... npx tsx tests/case-escalate-close.test.ts
 */
// The server pins its process to UTC before anything reads a clock
// (server/bootTimezone.ts, first import of server/index.ts). This file runs
// that server code in-process, so it pins the same clock first; without it
// the result depends on the host's zone, which production never runs in.
import "../server/bootTimezone";
import { randomUUID, randomBytes } from "crypto";
// server/auth rejects low-entropy/repeated-char secrets — use a real random one.
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = randomBytes(48).toString("hex");
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";
import { sql } from "drizzle-orm";
import { purgeTenantVia } from "./_tenant-cleanup";
// caseRoutes transitively imports server/auth, which validates SESSION_SECRET at
// module-load time — a static import would hoist ABOVE the env fallbacks set up
// top, so load it (and db) dynamically after the env is in place.
let db: any;
let autoCreateCaseForOffense: (offenseId: string, tenantId: string, severity: string) => Promise<void>;

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const T = "case-escclose-tenant";

async function seedOffense(status: string, severity: string): Promise<string> {
  const id = randomUUID();
  await db.execute(sql`INSERT INTO offenses (id, tenant_id, title, description, severity, status, category, source, resolved_at)
    VALUES (${id}, ${T}, ${"item-232 " + status + " offense"}, 'escalate-and-close regression', ${severity}, ${status},
            'intrusion', 'test', ${status === "closed" || status === "resolved" ? new Date() : null})`);
  return id;
}

async function caseRows(offenseId: string): Promise<any[]> {
  const r: any = await db.execute(sql`SELECT id, status, sla_deadline, sla_breached, closed_at, resolution_notes
    FROM cases WHERE tenant_id = ${T} AND offense_id = ${offenseId}`);
  return (r.rows ?? r) as any[];
}

async function main() {
  if (!process.env.DATABASE_URL) { console.log("⚠️  DATABASE_URL not set — skipping."); return; }
  ({ db } = await import("../server/db"));
  ({ autoCreateCaseForOffense } = await import("../server/caseRoutes"));
  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${T}, ${T}, ${T + "@local"}) ON CONFLICT (id) DO NOTHING`);
  await db.execute(sql`DELETE FROM cases WHERE tenant_id = ${T}`);
  await db.execute(sql`DELETE FROM offenses WHERE tenant_id = ${T}`);

  // ── Escalate-and-close: offense already CLOSED when the auto-case fires ───
  const closedOffense = await seedOffense("closed", "critical");
  await autoCreateCaseForOffense(closedOffense, T, "critical");
  const closedCases = await caseRows(closedOffense);
  ok(closedCases.length === 1, `closed offense escalation still creates the audit-trail case (got ${closedCases.length})`);
  const cc = closedCases[0] ?? {};
  ok(cc.status === "closed", `case for a closed offense is born CLOSED, not a phantom open case (got ${cc.status})`);
  ok(cc.sla_deadline === null, `born-closed case carries NO SLA deadline — no timer to breach (got ${cc.sla_deadline})`);
  ok(cc.sla_breached === false, "born-closed case is not SLA-breached");
  ok(cc.closed_at != null, "born-closed case has closedAt stamped");
  ok(typeof cc.resolution_notes === "string" && cc.resolution_notes.includes("already closed"),
    `resolution notes record WHY it was auto-closed (got ${JSON.stringify(cc.resolution_notes)})`);

  // Dedup still holds: re-escalating the same offense creates no second case.
  await autoCreateCaseForOffense(closedOffense, T, "critical");
  ok((await caseRows(closedOffense)).length === 1, "re-escalation of the same offense does not create a duplicate case");

  // ── false_positive is settled too ─────────────────────────────────────────
  const fpOffense = await seedOffense("false_positive", "high");
  await autoCreateCaseForOffense(fpOffense, T, "high");
  const fp = (await caseRows(fpOffense))[0] ?? {};
  ok(fp.status === "closed" && fp.sla_deadline === null, "false_positive offense also gets a born-closed, SLA-free case");

  // ── Control: an ACTIVE offense still gets the normal open, SLA-bound case ─
  const openOffense = await seedOffense("open", "high");
  const before = Date.now();
  await autoCreateCaseForOffense(openOffense, T, "high");
  const oc = (await caseRows(openOffense))[0] ?? {};
  ok(oc.status === "open", `active offense still gets an OPEN case (got ${oc.status})`);
  ok(oc.closed_at == null, "open case has no closedAt");
  const sla = oc.sla_deadline ? new Date(oc.sla_deadline).getTime() : 0;
  ok(sla > before && sla <= before + 25 * 3600_000, `open high-severity case keeps its ~24h SLA deadline (got ${oc.sla_deadline})`);

  // ── investigating (active) also stays open — the fix must not over-trigger ─
  const invOffense = await seedOffense("investigating", "critical");
  await autoCreateCaseForOffense(invOffense, T, "critical");
  const ic = (await caseRows(invOffense))[0] ?? {};
  ok(ic.status === "open" && ic.sla_deadline != null, "investigating offense still gets the open, SLA-bound case");

  await db.execute(sql`DELETE FROM cases WHERE tenant_id = ${T}`);
  await db.execute(sql`DELETE FROM offenses WHERE tenant_id = ${T}`);
}

main().then(async () => {
  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Escalate-and-close case lifecycle: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  // Own the cleanup: the tenant row and every per-tenant row its creation seeded
  // (tools/run-tests.cjs named this file as leaving its tenant behind).
  await purgeTenantVia((stmt) => db.execute(sql.raw(stmt)), T);
  if (failed > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
  console.log("✅ No phantom open/SLA case on escalate-and-close!");
  process.exit(0);
}).catch((e) => { console.error("crash:", e); process.exit(2); });
