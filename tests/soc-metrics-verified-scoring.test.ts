/**
 * SOC gamification points are awarded for actions the server can VERIFY, not
 * for actions the client says it took (D3-07, the part left open through
 * round fifteen: "self-attested SOC gamification scoring").
 *
 * POST /api/soc-metrics/record accepted `{ action, metadata }` and awarded
 * ACTION_POINTS[action] on the caller's word: `offense_resolved` with
 * `metadata.mttrMinutes: 1` in a loop was 40 points per request for offenses
 * that did not exist. Nothing in the product called the endpoint — every point
 * it ever awarded came from a hand-made request.
 *
 * Now a claim names the entity (`entityId`) and the server checks the
 * product's own record that THIS user performed THAT action on it within the
 * claim window — the alert row's assignee and the alert_notes trail the
 * acknowledge path writes; the offense row's resolution and the durable
 * `offense_updated` audit event the PATCH writes — and refuses a duplicate
 * (user, action, entity). MTTR is derived from the offense's own timestamps.
 *
 * What this gate drives, against the REAL server and database:
 *   1. the old self-attested body (no entityId) is refused; score unchanged;
 *   2. the derived actions (mttr_*, streak_day) and an unknown action are refused;
 *   3. an offense the caller did NOT resolve is refused (403), and one in
 *      another tenant is 404;
 *   4. after the caller resolves it through PATCH /api/offenses/:id, the claim
 *      is honoured with the catalogue's 15 points + the DERIVED fast-MTTR bonus
 *      (25: created 3 min before resolution), and a body `metadata.mttrMinutes`
 *      of 99999 changes nothing;
 *   5. claiming it again is 409 and awards nothing; a colleague who did not
 *      resolve it is refused;
 *   6. the same for an alert: unacknowledged → 403; after the caller's own
 *      POST /alerts/:id/acknowledge → 2 points; again → 409; colleague → 403;
 *   7. the metrics row carries exactly the verified counts (score 42,
 *      alertsTriaged 1, offensesResolved 1, one MTTR sample of 2–5 minutes,
 *      streak 1) and the ledger has exactly two rows for the caller;
 *   8. the handler's points never come from the body.
 *
 * RED-PROOF: replace server/socGamificationRoutes.ts with the version before
 * this change (git show <prior>:server/socGamificationRoutes.ts) — sections 1,
 * 2, 3, 5 and 6 fail: the self-attested body is honoured with 40 points, the
 * unresolved offense scores, and the duplicate scores again.
 *
 * Requires a live Postgres. Skips (exit 0) when DATABASE_URL is unreachable.
 * Creates disposable tenants named "soc-scoring gate <mark>" and removes them.
 *
 * Run: DATABASE_URL=... npx tsx tests/soc-metrics-verified-scoring.test.ts
 */
import { spawn, type ChildProcess } from "child_process";
import { join, dirname } from "path";
import { fileURLToPath } from "url";
import { readFileSync } from "fs";
import crypto from "crypto";
import pg from "pg";
import { requireLiveDbConnection } from "./_require-live-db";
import { freePort } from "./_free-port";
import { stripComments } from "./_strip-comments";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const DATABASE_URL = process.env.DATABASE_URL || "";
const PORT = await freePort();
const BASE = `http://127.0.0.1:${PORT}`;
const MARK = crypto.randomBytes(4).toString("hex");
const TENANT = `ss-gate-${MARK}`;
const OTHER = `ss-gate-o-${MARK}`;
const U1 = { email: `ss-u1-${MARK}@example.test`, password: `Ss!${MARK}Aa1` };
const U2 = { email: `ss-u2-${MARK}@example.test`, password: `Ss!${MARK}Bb1` };

let pass = 0, fail = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { pass++; console.log(`  ✓ ${msg}`); }
  else { fail++; console.log(`  ✗ FAIL: ${msg}`); }
}

const client = new pg.Client({ connectionString: DATABASE_URL });
try {
  await client.connect();
} catch (e: any) {
  requireLiveDbConnection("soc-metrics-verified-scoring", e);
}

let child: ChildProcess | null = null;
function cleanupProc(): void {
  if (child?.pid) { try { process.kill(-child.pid, "SIGKILL"); } catch { try { child.kill("SIGKILL"); } catch { /* gone */ } } }
}
process.on("exit", cleanupProc);

function session() {
  let cookie = "";
  return async function api(path: string, opts: { method?: string; body?: any } = {}) {
    const headers: Record<string, string> = { "content-type": "application/json", "x-requested-with": "XMLHttpRequest" };
    if (cookie) headers.cookie = cookie;
    const r = await fetch(`${BASE}${path}`, {
      method: opts.method ?? (opts.body !== undefined ? "POST" : "GET"),
      headers,
      body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
    });
    const sc = (r.headers as any).getSetCookie?.() ?? [];
    if (sc.length) cookie = sc.map((c: string) => c.split(";")[0]).join("; ");
    let json: any = null;
    try { json = JSON.parse(await r.text()); } catch { /* not json */ }
    return { status: r.status, json };
  };
}

async function seedPrincipal(tenant: string, tenantName: string, user: { email: string; password: string }, role: string, first: string): Promise<string> {
  const bcrypt = (await import("bcrypt")).default;
  const hash = await bcrypt.hash(user.password, 10);
  await client.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1, $2, $3) ON CONFLICT (id) DO NOTHING`,
    [tenant, tenantName, `${tenant}@example.test`]);
  const r = await client.query(
    `INSERT INTO users (email, first_name, password_hash, role, tenant_id, is_active, login_attempts, locked_until, eula_accepted_at, eula_version)
     VALUES ($1,$2,$3,$4,$5,true,0,NULL,now(),'2.0') RETURNING id`,
    [user.email, first, hash, role, tenant]);
  return r.rows[0].id;
}

async function seedOffense(tenant: string, createdBy: string, minutesAgo: number): Promise<string> {
  const id = crypto.randomUUID();
  await client.query(
    `INSERT INTO offenses (id, tenant_id, title, description, severity, status, category, source, created_by, created_at, first_seen, last_updated)
     VALUES ($1, $2, $3, 'gate offense', 'medium', 'open', 'threat_detection', 'correlation', $4, now() - ($5 || ' minutes')::interval, now(), now())`,
    [id, tenant, `ss offense ${MARK}`, createdBy, String(minutesAgo)]);
  return id;
}
async function seedAlert(tenant: string): Promise<string> {
  const id = crypto.randomUUID();
  await client.query(
    `INSERT INTO alerts (id, tenant_id, title, severity, category, status, created_at)
     VALUES ($1, $2, $3, 'medium', 'threat_detection', 'new', now())`,
    [id, tenant, `ss alert ${MARK}`]);
  return id;
}

async function cleanup() {
  try {
    await client.query(`DELETE FROM soc_scored_actions WHERE tenant_id IN ($1, $2)`, [TENANT, OTHER]).catch(() => {});
    await client.query(`DELETE FROM soc_achievements WHERE tenant_id IN ($1, $2)`, [TENANT, OTHER]).catch(() => {});
    await client.query(`DELETE FROM soc_analyst_metrics WHERE tenant_id IN ($1, $2)`, [TENANT, OTHER]).catch(() => {});
    await client.query(`DELETE FROM alert_notes WHERE alert_id IN (SELECT id FROM alerts WHERE tenant_id IN ($1, $2))`, [TENANT, OTHER]);
    await client.query(`DELETE FROM alerts WHERE tenant_id IN ($1, $2)`, [TENANT, OTHER]);
    await client.query(`DELETE FROM security_audit_events WHERE tenant_id IN ($1, $2)`, [TENANT, OTHER]).catch(() => {});
    await client.query(`DELETE FROM offenses WHERE tenant_id IN ($1, $2)`, [TENANT, OTHER]);
    await client.query(`DELETE FROM users WHERE tenant_id IN ($1, $2)`, [TENANT, OTHER]);
    await client.query(`DELETE FROM tenants WHERE id IN ($1, $2)`, [TENANT, OTHER]);
  } catch (e: any) { console.log(`  (cleanup: ${e?.message ?? e})`); }
}

console.log("\n── Boot the real server ──");
child = spawn(process.execPath, ["--import", "tsx", join(root, "server", "index.ts")], {
  cwd: root,
  env: {
    ...process.env,
    DATABASE_URL,
    PORT: String(PORT),
    NODE_ENV: "development",
    FIELD_ENCRYPTION_KEY: "0".repeat(64),
    SESSION_SECRET: "test-session-secret-at-least-32-chars-long",
    SYSLOG_ENABLED: "false",
  },
  stdio: ["ignore", "pipe", "pipe"],
  detached: true,
});
// The server's output is read as it arrives into a bounded tail. A pipe nobody reads fills at 64 KiB and
// blocks the process writing to it, and a boot that fails with no output is a CI log that explains nothing
// (db-simulation timed out here once after 180 s with no way to tell why).
const serverTail: string[] = [];
// The first lines too: the boot sequence says whether the server got as far as
// listening. And a line repeated back to back is kept once with a count — on
// 2026-11-08 the whole 60-line tail was one scheduler warning from one second,
// and a 180 s boot timeout ("db-simulation timed out here once after 180 s")
// recurred with nothing to say why.
const serverHead: string[] = [];
let lastLine = "", repeats = 0;
let serverExit: string | null = null;
const keepTail = (chunk: Buffer): void => {
  for (const line of chunk.toString().split("\n")) {
    if (!line) continue;
    if (serverHead.length < 40) serverHead.push(line);
    if (line === lastLine) { repeats++; serverTail[serverTail.length - 1] = `${line}  (×${repeats + 1})`; continue; }
    lastLine = line; repeats = 0;
    serverTail.push(line);
    if (serverTail.length > 60) serverTail.shift();
  }
};
child.stdout?.on("data", keepTail);
child.stderr?.on("data", keepTail);
child.on("exit", (code, signal) => { serverExit = `exited with code ${code ?? "none"}${signal ? ` (signal ${signal})` : ""}`; });
let healthy = false;
for (let i = 0; i < 180 && serverExit === null; i++) {
  try { if ((await fetch(`${BASE}/api/health`)).ok) { healthy = true; break; } } catch { /* not up */ }
  await new Promise((r) => setTimeout(r, 1000));
}
ok(healthy, "the server boots and serves /api/health");
if (!healthy) {
  console.log(`  the server ${serverExit ?? `was still running after 180 s and never answered /api/health on port ${PORT}`}; first ${serverHead.length} line(s) of its output:`);
  for (const line of serverHead) console.log(`    | ${line.slice(0, 300)}`);
  console.log(`  …and the last ${serverTail.length} (repeats collapsed):`);
  for (const line of serverTail) console.log(`    | ${line.slice(0, 300)}`);
  cleanupProc();
  process.exit(1);
}

const u1Id = await seedPrincipal(TENANT, `soc-scoring gate ${MARK}`, U1, "analyst", "SsOne");
const u2Id = await seedPrincipal(TENANT, `soc-scoring gate ${MARK}`, U2, "analyst", "SsTwo");
await client.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1, $2, $3) ON CONFLICT (id) DO NOTHING`,
  [OTHER, `soc-scoring gate other ${MARK}`, `${OTHER}@example.test`]);
const u1 = session(), u2 = session();
const l1 = await u1("/api/auth/login", { body: U1 });
const l2 = await u2("/api/auth/login", { body: U2 });
ok(l1.status === 200 && l2.status === 200, `both analysts log in (${l1.status}/${l2.status})`);

const REC = "/api/soc-metrics/record";
const score = async (s: ReturnType<typeof session>) => (await s("/api/soc-metrics/me")).json?.metrics?.score ?? -1;
/** The durable audit event is written asynchronously after the PATCH answers; allow it a moment. */
/**
 * Wait for a fire-and-forget credit to land in the ledger.
 *
 * Returns the row, or null if it never appears. Polling a durable row is the
 * deterministic form of this wait — sleeping a fixed interval and reading once
 * passes on a fast machine and fails in CI.
 */
async function ledgerUntil(userId: string, action: string, entityId: string, tries = 40): Promise<{ points: number; evidence: string } | null> {
  for (let i = 0; i < tries; i++) {
    const r = await client.query(
      `SELECT points, evidence FROM soc_scored_actions WHERE tenant_id = $1 AND user_id = $2 AND action = $3 AND entity_id = $4`,
      [TENANT, userId, action, entityId]);
    if (r.rowCount) return { points: Number(r.rows[0].points), evidence: String(r.rows[0].evidence ?? "") };
    await new Promise((res) => setTimeout(res, 200));
  }
  return null;
}

try {
  console.log("\n── 1. the old self-attested body is refused ──");
  const s0 = await score(u1);
  const old = await u1(REC, { body: { action: "offense_resolved", metadata: { mttrMinutes: 1 } } });
  ok(old.status === 400, `{ action, metadata } without an entity is a 400 (got ${old.status}: ${old.json?.error})`);
  ok((await score(u1)) === s0, `score unchanged (${s0})`);

  console.log("\n── 2. derived and unknown actions cannot be claimed ──");
  for (const action of ["mttr_under_5min", "mttr_under_30min", "streak_day"]) {
    const r = await u1(REC, { body: { action, entityId: crypto.randomUUID() } });
    ok(r.status === 400 && /derived/.test(r.json?.error ?? ""), `${action} is refused as derived (got ${r.status})`);
  }
  const unk = await u1(REC, { body: { action: "ciso_promotion", entityId: crypto.randomUUID() } });
  ok(unk.status === 400, `an unknown action is a 400 (got ${unk.status})`);
  const noEntity = await u1(REC, { body: { action: "alert_triaged" } });
  ok(noEntity.status === 400, `a claimable action without entityId is a 400 (got ${noEntity.status})`);
  ok((await score(u1)) === s0, `score still unchanged (${s0})`);

  console.log("\n── 3. an offense the caller did not resolve ──");
  const offense = await seedOffense(TENANT, u2Id, 3);
  const notYet = await u1(REC, { body: { action: "offense_resolved", entityId: offense } });
  ok(notYet.status === 403 && notYet.json?.pointsEarned === 0, `an open offense is not claimable (got ${notYet.status}: ${notYet.json?.reason})`);
  const foreign = await seedOffense(OTHER, u2Id, 3);
  await client.query(`UPDATE offenses SET status = 'resolved', resolved_at = now() WHERE id = $1`, [foreign]);
  const cross = await u1(REC, { body: { action: "offense_resolved", entityId: foreign } });
  ok(cross.status === 404, `a resolved offense in another tenant is 404 (got ${cross.status})`);
  const ghost = await u1(REC, { body: { action: "offense_resolved", entityId: crypto.randomUUID() } });
  ok(ghost.status === 404, `a non-existent offense is 404 (got ${ghost.status})`);

  console.log("\n── 4. resolving it for real pays by itself — no claim needed ──");
  // The PATCH route now credits the resolver directly (creditAnalystAction), so
  // the points arrive from doing the work rather than from asking for them.
  // Before that wiring, POST /record was the only way a point could ever be
  // awarded and nothing in the product called it: a resolved offense was worth
  // nothing unless somebody hand-made an HTTP request.
  const patched = await u1(`/api/offenses/${offense}`, { method: "PATCH", body: { status: "resolved" } });
  ok(patched.status === 200 && patched.json?.status === "resolved", `PATCH /api/offenses/:id resolves it (got ${patched.status})`);
  // The credit is fire-and-forget (an investigation must never fail because a
  // leaderboard did), so poll the ledger rather than assuming it has landed.
  const paid = await ledgerUntil(u1Id, "offense_resolved", offense);
  ok(paid !== null, `the resolve credited itself, with no claim  [${paid ? `${paid.points} pts, "${paid.evidence}"` : "NOTHING — the work path awarded nothing"}]`);
  ok(paid?.points === 15, `…the catalogue's 15 points are in the ledger (got ${paid?.points})`);
  ok(/audit event|assigned_to/.test(paid?.evidence ?? ""), `…and the evidence names the record consulted (${paid?.evidence})`);
  ok((await score(u1)) === s0 + 40,
    `…the score carries 15 + the 25 derived fast-MTTR bonus (expected ${s0 + 40}, got ${await score(u1)})`);

  console.log("\n── 5. duplicates and colleagues ──");
  // Including the analyst claiming work the platform already paid them for: the
  // ledger is keyed on (tenant, user, action, entity), so the second award is a
  // no-op however it arrives, and a body mttrMinutes of 99999 changes nothing.
  const dup = await u1(REC, { body: { action: "offense_resolved", entityId: offense, metadata: { mttrMinutes: 99999 } } });
  ok(dup.status === 409 && dup.json?.pointsEarned === 0, `claiming work the product already credited is 409 with 0 points (got ${dup.status})`);
  ok((await score(u1)) === s0 + 40, `score did not move on the duplicate (${s0 + 40})`);
  const s2 = await score(u2);
  const mate = await u2(REC, { body: { action: "offense_resolved", entityId: offense } });
  ok(mate.status === 403, `a colleague who did not resolve it is refused (got ${mate.status})`);
  ok((await score(u2)) === s2, "…and their score did not move");

  console.log("\n── 6. an alert: acknowledged by the caller ──");
  const alert = await seedAlert(TENANT);
  const early = await u1(REC, { body: { action: "alert_triaged", entityId: alert } });
  ok(early.status === 403, `an unacknowledged alert is not claimable (got ${early.status})`);
  const ack = await u1(`/api/siem/alerts/${alert}/acknowledge`, { body: {} });
  ok(ack.status === 200 && ack.json?.status === "acknowledged", `POST /alerts/:id/acknowledge works (got ${ack.status})`);
  const tri = await u1(REC, { body: { action: "alert_triaged", entityId: alert } });
  ok(tri.status === 200 && tri.json?.pointsEarned === 2, `the verified triage earns the catalogue's 2 points (got ${tri.status}, ${tri.json?.pointsEarned})`);
  const tri2 = await u1(REC, { body: { action: "alert_triaged", entityId: alert } });
  ok(tri2.status === 409, `again is 409 (got ${tri2.status})`);
  const mate2 = await u2(REC, { body: { action: "alert_triaged", entityId: alert } });
  ok(mate2.status === 403, `a colleague claiming the caller's triage is refused (got ${mate2.status})`);
  const closedClaim = await u1(REC, { body: { action: "alert_correctly_closed", entityId: alert } });
  ok(closedClaim.status === 403, `alert_correctly_closed on an alert that is only acknowledged is refused (got ${closedClaim.status})`);

  console.log("\n── 7. the metrics row and the ledger carry exactly the verified work ──");
  const me = await u1("/api/soc-metrics/me");
  const m = me.json?.metrics ?? {};
  ok(m.score === s0 + 42, `score is ${s0 + 42} (got ${m.score})`);
  ok(m.alertsTriaged === 1 && m.offensesResolved === 1, `alertsTriaged=1 offensesResolved=1 (got ${m.alertsTriaged}/${m.offensesResolved})`);
  ok(m.mttrSampleCount === 1 && m.meanTimeToResolve >= 2 && m.meanTimeToResolve <= 5,
    `one MTTR sample, derived from the offense's clock, of 2–5 min (got ${m.mttrSampleCount} sample(s), ${m.meanTimeToResolve})`);
  ok(m.streakDays === 1, `streak is 1 after the first verified day (got ${m.streakDays})`);
  const ledger = await client.query(`SELECT action, entity_id, points FROM soc_scored_actions WHERE tenant_id = $1 AND user_id = $2 ORDER BY action`, [TENANT, u1Id]);
  ok(ledger.rowCount === 2, `two ledger rows for the caller (got ${ledger.rowCount})`);
  ok(ledger.rows.some((r) => r.action === "alert_triaged" && r.entity_id === alert && r.points === 2)
    && ledger.rows.some((r) => r.action === "offense_resolved" && r.entity_id === offense && r.points === 15), "…one per verified (action, entity) with the catalogue points");
  const u2Ledger = await client.query(`SELECT count(*)::int AS n FROM soc_scored_actions WHERE tenant_id = $1 AND user_id = $2`, [TENANT, u2Id]);
  ok(u2Ledger.rows[0].n === 0, "nothing in the ledger for the colleague");

  console.log("\n── 8. the handler never takes points from the body ──");
  // Comments stripped: a prose mention of verifyClaim would otherwise satisfy
  // an assertion about calling it.
  const src = stripComments(readFileSync(join(root, "server", "socGamificationRoutes.ts"), "utf8"));
  const start = src.indexOf('app.post("/api/soc-metrics/record"');
  const handler = src.slice(start, src.indexOf("  app.", start + 10));
  ok(start > 0 && !/body\.points|metadata\.points|metadata\?\.mttrMinutes|body\.mttrMinutes/.test(handler), "no points or MTTR are read from the request body");
  // The ledger write moved into awardVerifiedAction() when the product's own
  // work paths started crediting directly — the route verifies and delegates,
  // and the award is what writes soc_scored_actions. Both halves are asserted
  // where they now live, rather than file-wide, which would pass even if the
  // route stopped verifying.
  ok(start > 0 && /verifyClaim\(/.test(handler) && /awardVerifiedAction\(/.test(handler),
    "the route verifies the claim and delegates to the single award path");
  const awardStart = src.indexOf("export async function awardVerifiedAction(");
  const awardEnd = src.indexOf("\nexport ", awardStart + 10);
  const award = src.slice(awardStart, awardEnd > 0 ? awardEnd : awardStart + 8000);
  ok(awardStart > 0 && /socScoredActions/.test(award) && /onConflictDoNothing/.test(award),
    "…and the award writes the dedup ledger, so the same work cannot be paid twice");
} finally {
  cleanupProc();
  await cleanup();
  await client.end();
}

console.log(`\n═══════════════════════════════════════════════════\n  SOC verified-scoring gate: ${pass} passed, ${fail} failed\n═══════════════════════════════════════════════════`);
if (fail > 0) { console.log("❌ Gamification points can still be self-attested."); process.exit(1); }
console.log("✅ Points are awarded only for actions the product's own record shows the caller performed, once each.");
