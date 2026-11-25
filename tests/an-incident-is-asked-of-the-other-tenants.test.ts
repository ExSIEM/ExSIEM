/** ExSIEM — release regression test. */
/**
 * "Did this happen to anyone else?" — one offense, replayed against the other
 * tenants the caller may read, and against no others.
 *
 * WHY. An MSSP that has just worked an incident for one customer holds, in that
 * customer's logs, a description of the attack nobody else has: the unusual
 * actions it took, in the hour it took them, and the outside addresses it
 * used. Every other customer's logs are in the same SIEM, and the question was
 * asked by rewriting searches by hand, one tenant at a time.
 *
 * WHAT IS PINNED.
 *   1. The pattern: the offense's structured actions, minus the ones that are
 *      routine in its own tenant; its public addresses, and not its private ones.
 *   2. The match: one account or host elsewhere performing most of the pattern
 *      within a span as long as the incident's. The same actions spread over
 *      weeks, or split between two accounts, are not a match; fewer than three
 *      unusual actions is not a pattern.
 *   3. Live, over HTTP with the real tenant isolation and a real hierarchy: a
 *      parent's aggregated request finds the child where the attack repeats —
 *      by shape and by address — and the child where only the address was
 *      seen; says nothing of a tenant outside its scope where the same attack
 *      also is; a single-tenant request is told how to ask; an offense outside
 *      the scope is 404; no session, no answer.
 *
 *   4. The offense page shows it, on demand, and does not present a failed or
 *      empty search as "it did not happen".
 *
 * Not shown: scale. The grouped search is bounded (days, row cap) but was not
 * timed on a large estate.
 *
 * Run: npx tsx --env-file=.env tests/an-incident-is-asked-of-the-other-tenants.test.ts
 */
import express from "express";
import { randomUUID } from "node:crypto";
import { requireLiveDb } from "./_require-live-db";
import { derivePattern, scoreShapeMatches, MIN_PATTERN, type EvidenceLog, type ShapeRow } from "../server/attackReplay";

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; fails.push(m); console.log(`  ✗ FAIL: ${m}`); } };

const H = 3_600_000;
const T0 = Date.UTC(2026, 10, 20, 14, 0, 0);
// What the intruder did, as the cloud audit log names it.
const ATTACK = ["CreateAccessKey", "AttachUserPolicy", "PutBucketPolicy", "DeleteTrail", "CreateLoginProfile"];
const ev = (action: string, min: number, o: Partial<EvidenceLog> = {}): EvidenceLog => ({ timestamp: new Date(T0 + min * 60_000), category: "cloud", action, sourceIp: "45.83.64.77", destinationIp: "10.0.0.5", ...o });

console.log("\n=== 1. the pattern ===");
{
  const evidence = [...ATTACK.map((a, i) => ev(a, i * 6)), ev("ConsoleLogin", 1), ev("ListBuckets", 2), ev("unknown", 3), { timestamp: new Date(T0), category: "network", action: null, sourceIp: "91.92.109.9", destinationIp: "192.168.1.4" }];
  const use = new Map([["cloud|consolelogin", 80], ["cloud|listbuckets", 30], ["cloud|createaccesskey", 2], ["cloud|deletetrail", 0]]);
  const p = derivePattern(evidence, use, 100);
  ok(p.shapes.join(",") === ATTACK.map((a) => `cloud|${a.toLowerCase()}`).sort().join(","), `the unusual actions are the pattern  [${p.shapes.length}: ${p.shapes.map((s) => s.split("|")[1]).join(", ")}]`);
  ok(p.routine.join(",") === "cloud|consolelogin,cloud|listbuckets", "the ones most of the home tenant performs are set aside as routine");
  ok(p.addresses.join(",") === "45.83.64.77,91.92.109.9", `its public addresses are kept and its private ones are not  [${p.addresses.join(", ")}]`);
  ok(p.spanHours === 1, `the incident's span is measured in hours, at least one  [${p.spanHours}]`);
  ok(derivePattern(evidence, new Map(), 3).shapes.length === 7, "in a tiny tenant nothing is called routine on the strength of a handful of accounts");
}

console.log("\n=== 2. the match ===");
{
  const pattern = { shapes: ATTACK.map((a) => `cloud|${a.toLowerCase()}`).sort(), routine: [], addresses: [], spanHours: 2 };
  const row = (tenantId: string, entity: string, action: string, hour: number): ShapeRow => ({ tenantId, entity, shape: `cloud|${action.toLowerCase()}`, hour: T0 + hour * H, n: 1 });
  const same = ATTACK.slice(0, 4).map((a, i) => row("t-b", "svc-deploy", a, i % 2));
  const m = scoreShapeMatches(pattern, same);
  ok(m.length === 1 && m[0].entity === "svc-deploy" && m[0].matched.length === 4 && m[0].of === 5, `four of the five by one account inside the span: a match  [${m[0]?.matched.length} of ${m[0]?.of}]`);
  ok(scoreShapeMatches(pattern, ATTACK.map((a, i) => row("t-c", "admin", a, i * 24 * 9))).length === 0, "the same five spread over weeks are not");
  ok(scoreShapeMatches(pattern, [...ATTACK.slice(0, 2).map((a) => row("t-d", "alice", a, 0)), ...ATTACK.slice(2, 4).map((a) => row("t-d", "bob", a, 0)), row("t-d", "carol", ATTACK[4], 0)]).length === 0, "nor split between three accounts, none of them doing most of it");
  ok(scoreShapeMatches(pattern, ATTACK.slice(0, 2).map((a) => row("t-e", "x", a, 0))).length === 0, "two of five is not most of it");
  ok(scoreShapeMatches({ ...pattern, shapes: pattern.shapes.slice(0, MIN_PATTERN - 1) }, same).length === 0, `fewer than ${MIN_PATTERN} unusual actions is not a pattern`);
}

console.log("\n=== 4. where it is shown ===");
{
  const { readFileSync } = await import("node:fs");
  const { join, dirname } = await import("node:path");
  const { fileURLToPath } = await import("node:url");
  const root = join(dirname(fileURLToPath(import.meta.url)), "..");
  const page = readFileSync(join(root, "client/src/pages/offense-detail.tsx"), "utf8");
  const card = readFileSync(join(root, "client/src/components/AttackReplayCard.tsx"), "utf8");
  ok(/<AttackReplayCard offenseId=\{offense\.id\} \/>/.test(page), "the offense page carries the card, for the offense on screen");
  ok(/enabled: asked/.test(card) && /setAsked\(true\)/.test(card), "it searches when asked, not because the page opened");
  ok(/A failed search says nothing about whether it happened elsewhere/.test(card) && /not proof it did not happen there/.test(card),
    "a failed search and an empty answer are each said to be what they are — neither reads as \"it did not happen\"");
}

if (!requireLiveDb("the route on a real database")) {
  console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
  process.exit(failed ? 1 : 0);
}

console.log("\n=== 3. live: a parent asks the tenants below it ===");
process.env.SESSION_SECRET ||= randomUUID() + randomUUID();
process.env.FIELD_ENCRYPTION_KEY ||= randomUUID().replace(/-/g, "") + randomUUID().replace(/-/g, "");
process.env.EXSIEM_OFFLINE ||= "true";
const { db } = await import("../server/db");
const { sql } = await import("drizzle-orm");
const { registerAttackReplayRoutes } = await import("../server/attackReplayRoutes");
const { invalidateHierarchyCache } = await import("../server/tenantHierarchy");
const S = randomUUID().slice(0, 8);
// parent ← home (where the incident was), repeat (same attack), touched (address only); outside: not under the parent, same attack.
const T = { parent: randomUUID(), home: randomUUID(), repeat: randomUUID(), touched: randomUUID(), outside: randomUUID() };
const U = { parent: randomUUID(), home: randomUUID() };
const all = Object.values(T);
let SESSION: Record<string, any> | null = null;
const app = express();
app.use((req: any, _res, next) => { req.session = { ...(SESSION ?? {}), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() }; next(); });
registerAttackReplayRoutes(app as any);
const server = app.listen(0);
await new Promise<void>((r) => server.once("listening", () => r()));
const port = (server.address() as any).port;
const get = async (path: string, aggregated = false) => {
  const r = await fetch(`http://127.0.0.1:${port}${path}`, { headers: aggregated ? { "x-tenant-scope": "aggregated" } : {} });
  let b: any = null; try { b = await r.json(); } catch { /* not json */ }
  return { status: r.status, body: b };
};
const cleanup = async () => {
  for (const t of all) {
    await db.execute(sql`DELETE FROM tenant_parent_links WHERE tenant_id = ${t} OR parent_tenant_id = ${t}`).catch(() => {});
    await db.execute(sql`DELETE FROM log_offense_mapping WHERE offense_id IN (SELECT id FROM offenses WHERE tenant_id = ${t})`).catch(() => {});
    await db.execute(sql`DELETE FROM offenses WHERE tenant_id = ${t}`).catch(() => {});
    await db.execute(sql`DELETE FROM security_logs WHERE tenant_id = ${t}`).catch(() => {});
    await db.execute(sql`DELETE FROM users WHERE tenant_id = ${t}`).catch(() => {});
  }
  for (const t of all) await db.execute(sql`DELETE FROM tenants WHERE id = ${t}`).catch(() => {});
  invalidateHierarchyCache();
};
try {
  for (const [k, t] of Object.entries(T)) await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${t}, ${`replay-${k}-${S}`}, ${`${k}-${S}@example.test`})`);
  for (const child of [T.home, T.repeat, T.touched]) await db.execute(sql`INSERT INTO tenant_parent_links (tenant_id, parent_tenant_id) VALUES (${child}, ${T.parent})`);
  invalidateHierarchyCache();
  await db.execute(sql`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES (${U.parent}, ${`p-${S}@example.test`}, 'Pat', 'Parent', ${T.parent}, 'admin')`);
  await db.execute(sql`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES (${U.home}, ${`h-${S}@example.test`}, 'Hal', 'Home', ${T.home}, 'admin')`);

  const log = async (tenant: string, user: string, action: string, minutesAgo: number, srcIp = "45.83.64.77") => {
    const id = randomUUID();
    await db.execute(sql`INSERT INTO security_logs (id, tenant_id, timestamp, source, level, message, category, action, "user", source_ip, destination_ip)
                         VALUES (${id}, ${tenant}, now() - (${minutesAgo} || ' minutes')::interval, 'aws-cloudtrail', 'info', ${action + " by " + user}, 'cloud', ${action}, ${user}, ${srcIp}, '10.0.0.5')`);
    return id;
  };
  // Home: thirty accounts sign in (routine); one runs the attack.
  for (let i = 0; i < 30; i++) await log(T.home, `staff${i}`, "ConsoleLogin", 600 + i, "10.1.1.1");
  const evidenceIds = [await log(T.home, "jdoe", "ConsoleLogin", 125)];
  for (const [i, a] of ATTACK.entries()) evidenceIds.push(await log(T.home, "jdoe", a, 120 - i * 5));
  const offenseId = randomUUID();
  await db.execute(sql`INSERT INTO offenses (id, tenant_id, title, description, severity, category, source) VALUES (${offenseId}, ${T.home}, ${`replay ${S}`}, 'cloud account takeover', 'critical', 'cloud', 'test')`);
  for (const id of evidenceIds) await db.execute(sql`INSERT INTO log_offense_mapping (log_id, offense_id) VALUES (${id}, ${offenseId})`);
  // The same attack in a child and in a tenant outside the parent; an address-only touch in another child.
  for (const [i, a] of ATTACK.entries()) { await log(T.repeat, "svc-deploy", a, 3000 - i * 4); await log(T.outside, "root", a, 2000 - i * 4); }
  await log(T.repeat, "staff", "ConsoleLogin", 50, "10.2.2.2");
  await log(T.touched, "guest", "ConsoleLogin", 400);                                   // same outside address, nothing else
  const strayOffense = randomUUID();
  await db.execute(sql`INSERT INTO offenses (id, tenant_id, title, description, severity, category, source) VALUES (${strayOffense}, ${T.outside}, ${`outside ${S}`}, 'x', 'high', 'cloud', 'test')`);

  SESSION = null;
  ok((await get(`/api/offenses/${offenseId}/replay`, true)).status === 401, "no session, no answer");
  SESSION = { nativeUserId: U.home, loginAt: Date.now() };
  const single = await get(`/api/offenses/${offenseId}/replay`);
  ok(single.status === 409 && single.body?.error === "replay_needs_more_than_one_tenant" && /X-Tenant-Scope: aggregated/.test(single.body?.message ?? ""), `a request confined to one tenant is told there is nobody to ask, and how to ask  [${single.status}]`);

  SESSION = { nativeUserId: U.parent, loginAt: Date.now() };
  const r = await get(`/api/offenses/${offenseId}/replay?days=14`, true);
  const byT = (t: string) => (r.body?.tenants ?? []).find((x: any) => x.tenantId === t);
  ok(r.status === 200 && r.body?.replayedBy?.join(",") === "shape,address" && r.body?.tenantsSearched === 3, `the parent's aggregated request is answered, by shape and by address, over the three other tenants in its scope  [${r.status}: ${r.body?.replayedBy}; ${r.body?.tenantsSearched}]`);
  ok(r.body?.pattern?.shapes?.length === 5 && r.body.pattern.routine.join(",") === "cloud|consolelogin" && r.body.pattern.addresses.join(",") === "45.83.64.77", `the pattern is the five unusual actions and the one public address; signing in is routine  [${r.body?.pattern?.shapes?.length}; ${r.body?.pattern?.routine}]`);
  const rep = byT(T.repeat);
  ok(rep?.shapeMatches?.length === 1 && rep.shapeMatches[0].entity === "svc-deploy" && rep.shapeMatches[0].matched.length === 5 && rep.tenantName === `replay-repeat-${S}`, `the child where it repeats is named, with the account and how much of the pattern it showed  [${rep?.shapeMatches?.[0]?.entity}: ${rep?.shapeMatches?.[0]?.matched?.length} of 5]`);
  ok(rep?.addressHits?.[0]?.address === "45.83.64.77" && rep.addressHits[0].events === 5, "…and the address was seen there too");
  const tch = byT(T.touched);
  ok(tch?.shapeMatches?.length === 0 && tch.addressHits?.length === 1 && tch.addressHits[0].events === 1, "the child the address only touched is listed for the address alone");
  ok(!byT(T.outside) && !JSON.stringify(r.body).includes(T.outside) && !byT(T.home), "the tenant outside the parent's scope — where the same attack also is — is not mentioned, nor is the home tenant itself");
  ok((await get(`/api/offenses/${strayOffense}/replay`, true)).status === 404 && (await get(`/api/offenses/${randomUUID()}/replay`, true)).status === 404, "an offense outside the scope, and one that does not exist, are both 404");
  ok((await get(`/api/offenses/not%20an%20id/replay`, true)).status === 400, "a malformed id is refused");
} finally {
  await cleanup();
  server.close();
}

console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
if (failed) console.log("FAILURES:\n - " + fails.join("\n - "));
process.exit(failed ? 1 : 0);
