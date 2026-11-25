/** ExSIEM — release regression test. */
/**
 * Before an account is disabled or a host isolated, the logs are asked what
 * depends on it.
 *
 * WHY. The moment an analyst reaches for "disable the account" is the moment
 * they know least about it: is svc-backup a person, or what every nightly job
 * runs as? Is 10.4.2.20 a laptop, or the database forty services use? Guess
 * wrong one way and the intruder keeps the account; the other way, the
 * response is the outage. The logs hold most of the answer and nothing read it.
 *
 * WHAT IS PINNED.
 *   1. An account: one that works round the clock on most days is called
 *      unattended and high impact; a person's hours are not; five or more
 *      systems is medium; an account the logs never mention is "unknown" —
 *      never "safe".
 *   2. A host: a port with five or more clients is a shared service and high
 *      impact, named by what the port is; a host nothing connects to is not.
 *   3. Live, on a real database: the route returns the caller's tenant's
 *      answer for a service account, a person, a database host and a laptop;
 *      nothing of another tenant's; bad input is refused; no session, no answer.
 *   4. The confirmation dialog shows it for the two containments it applies to.
 *
 * Not shown: a dependency that logged nothing in the window — the answer says
 * so itself.
 *
 * Run: npx tsx --env-file=.env tests/a-containment-says-what-it-would-interrupt.test.ts
 */
import express from "express";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { requireLiveDb } from "./_require-live-db";
import { summariseUserImpact, summariseHostImpact, UNATTENDED_HOURS, SHARED_SERVICE_CLIENTS } from "../server/containmentImpact";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; fails.push(m); console.log(`  ✗ FAIL: ${m}`); } };
const sys = (n: number) => Array.from({ length: n }, (_, i) => ({ system: `sys-${i}`, events: 100 - i, lastSeen: "2026-11-24T10:00:00.000Z" }));

console.log("\n=== 1. an account ===");
{
  const svc = summariseUserImpact("svc-backup", { windowDays: 30, systems: sys(12), events: 40_000, activeDays: 30, activeHours: 24, addresses: 3, lastSeen: "2026-11-24T10:00:00.000Z" });
  ok(svc.impact === "high" && /likely to stop automated work on 12 systems/.test(svc.headline) && svc.findings.some((f) => /not a person's pattern/.test(f)), `round the clock on every day: unattended, high  [${svc.headline}]`);
  const person = summariseUserImpact("dana", { windowDays: 30, systems: sys(3), events: 900, activeDays: 21, activeHours: 10, addresses: 2, lastSeen: "2026-11-24T10:00:00.000Z" });
  ok(person.impact === "low" && /locks a person out of 3 systems/.test(person.headline) && person.findings.some((f) => /pattern of a person at work/.test(f)), `ten hours of the day on working days: a person, low  [${person.headline}]`);
  ok(summariseUserImpact("erin", { windowDays: 30, systems: sys(7), events: 900, activeDays: 21, activeHours: 11, addresses: 2, lastSeen: null }).impact === "medium", "a person on seven systems is medium");
  ok(summariseUserImpact("night", { windowDays: 30, systems: sys(2), events: 500, activeDays: 2, activeHours: UNATTENDED_HOURS, addresses: 1, lastSeen: null }).impact === "low", "all hours on two days out of thirty is one long incident, not a schedule");
  const none = summariseUserImpact("ghost", { windowDays: 30, systems: [], events: 0, activeDays: 0, activeHours: 0, addresses: 0, lastSeen: null });
  ok(none.impact === "unknown" && /absence of evidence/.test(none.findings[0]) && !/safe to|nothing depends/i.test(none.headline), "an account the logs never mention is unknown — it is not called safe");
  ok([svc, person, none].every((s) => /From the last 30 days of logs only/.test(s.caveat)), "every answer says it is from the logs of that window only");
}

console.log("\n=== 2. a host ===");
{
  const dbh = summariseHostImpact("db-02 (10.4.2.20)", { windowDays: 30, users: [{ user: "postgres", events: 9, lastSeen: "" }], services: [{ port: 5432, clients: 41, events: 90_000 }, { port: 22, clients: 2, events: 40 }], outboundPeers: 3, events: 91_000, lastSeen: "2026-11-24T10:00:00.000Z" });
  ok(dbh.impact === "high" && /cuts off PostgreSQL \(port 5432\) for 41 clients/.test(dbh.headline), `a port with forty-one clients is a shared service, named for what it is  [${dbh.headline}]`);
  const two = summariseHostImpact("app-01", { windowDays: 30, users: [], services: [{ port: 443, clients: 60, events: 1 }, { port: 5672, clients: 9, events: 1 }, { port: 22, clients: 1, events: 1 }], outboundPeers: 0, events: 5, lastSeen: null });
  ok(/HTTPS \(port 443\) for 60 clients and 1 other shared service/.test(two.headline), "two shared services are both counted");
  const laptop = summariseHostImpact("lt-114", { windowDays: 30, users: [{ user: "dana", events: 800, lastSeen: "" }], services: [], outboundPeers: 120, events: 800, lastSeen: null });
  ok(laptop.impact === "low" && /interrupts 1 account using it; it was not seen providing a service/.test(laptop.headline), `a host nothing connects to: low  [${laptop.headline}]`);
  ok(summariseHostImpact("jump", { windowDays: 30, users: [], services: [{ port: 22, clients: SHARED_SERVICE_CLIENTS - 1, events: 30 }], outboundPeers: 9, events: 30, lastSeen: null }).impact === "medium", `${SHARED_SERVICE_CLIENTS - 1} clients on a port is a service a few use: medium`);
  ok(summariseHostImpact("ghost", { windowDays: 30, users: [], services: [], outboundPeers: 0, events: 0, lastSeen: null }).impact === "unknown", "a host the logs never mention is unknown");
}

console.log("\n=== 4. where it is shown ===");
{
  const panel = readFileSync(join(ROOT, "client/src/components/SoarActionsPanel.tsx"), "utf8");
  ok(/pendingAction\?\.id === "disable_user" \|\| pendingAction\?\.id === "isolate_host" \? \(\s*<ContainmentImpactPreview kind=\{pendingAction\.id === "disable_user" \? "user" : "host"\} target=\{targetValue\} \/>/.test(panel),
    "the confirmation dialog shows the preview for Disable user and Isolate host, on the target that will be acted on");
  const preview = readFileSync(join(ROOT, "client/src/components/response/ContainmentImpactPreview.tsx"), "utf8");
  ok(/That is not a sign that nothing does/.test(preview) && /data\.caveat/.test(preview), "a failed lookup is not shown as \"nothing depends on it\", and the caveat is shown with every answer");
}

if (!requireLiveDb("the route on a real database")) {
  console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
  process.exit(failed ? 1 : 0);
}

console.log("\n=== 3. live: the route ===");
process.env.SESSION_SECRET ||= randomUUID() + randomUUID();
process.env.FIELD_ENCRYPTION_KEY ||= randomUUID().replace(/-/g, "") + randomUUID().replace(/-/g, "");
process.env.EXSIEM_OFFLINE ||= "true";
const { db } = await import("../server/db");
const { sql } = await import("drizzle-orm");
const { registerContainmentImpactRoutes } = await import("../server/containmentImpactRoutes");
const S = randomUUID().slice(0, 8);
const tenantA = randomUUID(), tenantB = randomUUID(), userA = randomUUID(), userB = randomUUID();
let SESSION: Record<string, any> | null = null;
const app = express();
app.use((req: any, _res, next) => { req.session = { ...(SESSION ?? {}), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() }; next(); });
registerContainmentImpactRoutes(app as any);
const server = app.listen(0);
await new Promise<void>((r) => server.once("listening", () => r()));
const port = (server.address() as any).port;
const get = async (path: string) => { const r = await fetch(`http://127.0.0.1:${port}${path}`); let b: any = null; try { b = await r.json(); } catch { /* not json */ } return { status: r.status, body: b }; };
try {
  for (const [t, n] of [[tenantA, "A"], [tenantB, "B"]] as const) await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${t}, ${`imp-${n}-${S}`}, ${`${n}-${S}@example.test`})`);
  await db.execute(sql`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES (${userA}, ${`a-${S}@example.test`}, 'Ann', 'Analyst', ${tenantA}, 'analyst')`);
  await db.execute(sql`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES (${userB}, ${`b-${S}@example.test`}, 'Bo', 'Analyst', ${tenantB}, 'analyst')`);
  // svc-backup: every hour of 20 days, on 8 systems. dana: 09:00–17:00 on 15 days, on 2. Forty clients of 10.4.2.20:5432.
  await db.execute(sql`INSERT INTO security_logs (id, tenant_id, timestamp, source, level, message, category, "user", source_ip)
    SELECT gen_random_uuid(), ${tenantA}, date_trunc('day', now()) - (d || ' days')::interval + (h || ' hours')::interval, 'srv-' || ((d + h) % 8), 'info', 'job run', 'system', 'SVC-Backup', '10.4.0.' || (h % 3)
      FROM generate_series(1, 20) d, generate_series(0, 23) h`);
  await db.execute(sql`INSERT INTO security_logs (id, tenant_id, timestamp, source, level, message, category, "user", source_ip)
    SELECT gen_random_uuid(), ${tenantA}, date_trunc('day', now()) - (d || ' days')::interval + (h || ' hours')::interval, CASE WHEN h % 2 = 0 THEN 'okta' ELSE 'm365' END, 'info', 'sign-in', 'authentication', 'dana', '10.7.7.7'
      FROM generate_series(1, 15) d, generate_series(9, 16) h`);
  await db.execute(sql`INSERT INTO security_logs (id, tenant_id, timestamp, source, level, message, category, source_ip, destination_ip, port)
    SELECT gen_random_uuid(), ${tenantA}, now() - (c || ' hours')::interval, 'fw-01', 'info', 'allow', 'network', '10.5.0.' || c, '10.4.2.20', 5432 FROM generate_series(1, 40) c`);
  await db.execute(sql`INSERT INTO security_logs (id, tenant_id, timestamp, source, level, message, category, "user") VALUES (gen_random_uuid(), ${tenantA}, now() - interval '2 hours', 'lt-114', 'info', 'logon', 'authentication', 'dana')`);
  await db.execute(sql`INSERT INTO security_logs (id, tenant_id, timestamp, source, level, message, category, "user") VALUES (gen_random_uuid(), ${tenantB}, now() - interval '2 hours', 'b-host', 'info', 'logon', 'authentication', 'svc-backup')`);

  SESSION = null;
  ok((await get("/api/containment/impact?kind=user&target=dana")).status === 401, "no session, no answer");
  SESSION = { nativeUserId: userA, loginAt: Date.now() };
  const svc = await get("/api/containment/impact?kind=user&target=svc-backup&days=30");
  ok(svc.status === 200 && svc.body?.impact === "high" && /automated work on 8 systems/.test(svc.body?.headline ?? ""), `the service account, whatever case it is typed in: high  [${svc.status}: ${svc.body?.headline}]`);
  ok(!JSON.stringify(svc.body).includes("b-host"), "…counting nothing of another tenant's logs");
  const dana = await get("/api/containment/impact?kind=user&target=dana");
  ok(dana.body?.impact === "low" && /locks a person out of 3 systems/.test(dana.body?.headline ?? ""), `the person: low  [${dana.body?.headline}]`);
  const dbh = await get("/api/containment/impact?kind=host&ip=10.4.2.20");
  ok(dbh.body?.impact === "high" && /PostgreSQL \(port 5432\) for 40 clients/.test(dbh.body?.headline ?? ""), `the database host, by its address: high  [${dbh.body?.headline}]`);
  const lt = await get("/api/containment/impact?kind=host&host=lt-114");
  ok(lt.body?.impact === "low" && /1 account using it/.test(lt.body?.headline ?? ""), `the laptop, by its name: low  [${lt.body?.headline}]`);
  ok((await get("/api/containment/impact?kind=user&target=nobody-here")).body?.impact === "unknown", "a name the logs never mention: unknown");
  ok((await get("/api/containment/impact?kind=host")).status === 400 && (await get("/api/containment/impact?kind=host&ip=not%20an%20ip")).status === 400 && (await get("/api/containment/impact?kind=wipe&target=x")).status === 400 && (await get("/api/containment/impact?kind=user")).status === 400,
    "a host with neither name nor address, a bad address, an unknown kind and a missing target are refused");
  SESSION = { nativeUserId: userB, loginAt: Date.now() };
  const other = await get("/api/containment/impact?kind=user&target=svc-backup");
  ok(other.body?.impact === "low" && /1 system/.test(other.body?.headline ?? ""), `the other tenant's account of the same name is judged on its own logs  [${other.body?.headline}]`);
} finally {
  for (const t of [tenantA, tenantB]) {
    await db.execute(sql`DELETE FROM security_logs WHERE tenant_id = ${t}`).catch(() => {});
    await db.execute(sql`DELETE FROM users WHERE tenant_id = ${t}`).catch(() => {});
    await db.execute(sql`DELETE FROM tenants WHERE id = ${t}`).catch(() => {});
  }
  server.close();
}

console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
if (failed) console.log("FAILURES:\n - " + fails.join("\n - "));
process.exit(failed ? 1 : 0);
