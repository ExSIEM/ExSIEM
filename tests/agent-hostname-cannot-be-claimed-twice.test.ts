/** ExSIEM — release regression test. */
/**
 * A fleet enrollment token could enrol a fake agent under a live host's
 * hostname and capture that host's containment, kill_process and live queries.
 *
 * POST /api/agents/enroll stored the body hostname as given (only the agent
 * NAME got a suffix), and the dispatcher picked the most recently seen agent
 * whose hostname matched. So a token holder enrolled "dc01", heartbeated, and
 * the next "isolate dc01" was queued on the impostor while the real dc01 stayed
 * connected; an agent_query to dc01 answered from the impostor.
 *
 * WHAT THIS CHECKS, through the real enroll route and the real dispatcher
 * against a real database:
 *   1. enrolling a hostname an ACTIVE agent of the tenant holds, in contact
 *      within the live window, is refused 409 — case and a trailing dot do not
 *      get round it — with a message that says what to do; the refusal is a
 *      security audit event and does not spend a token use;
 *   2. a re-imaged host enrols once an admin has revoked the old agent (a
 *      merely silent one still holds the name); another tenant's live agent of
 *      the same name is no obstacle;
 *   3. when two live agents still claim a host (enrolled before this check, or
 *      before an offline host's name was held), isolate_host and kill_process are
 *      queued on BOTH and the result says so; the undo reaches both;
 *   4. a live query to that host is refused, naming both agents;
 *   5. several agents behind one NAT address are not all isolated by that
 *      address — none is chosen;
 *   6. fifty never-heartbeating agents named like the host do not hide the
 *      live one (the old lookup was a 50-row substring search, worst first).
 *
 * Shown to fail: with the refuseHeldHostnameClaim call removed from the enroll
 * route, pin 1 goes red (201 instead of 409); with findLiveAgentsForTarget
 * returning only the freshest match, pins 3 and 4 go red.
 *
 * Run: DATABASE_URL=… npx tsx tests/agent-hostname-cannot-be-claimed-twice.test.ts
 */
import express from "express";
import pg from "pg";
import { randomBytes, randomUUID } from "node:crypto";
import { purgeTenant } from "./_tenant-cleanup";

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) { console.error("DATABASE_URL must be set — this gate drives the real enroll route and dispatcher against a real database."); process.exit(1); }
process.env.SESSION_SECRET ||= randomUUID() + randomUUID();
process.env.FIELD_ENCRYPTION_KEY ||= randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE ||= "true";
process.env.INGEST_QUEUE_MODE = "off";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const pool = new pg.Pool({ connectionString: DATABASE_URL });
const S = randomUUID().slice(0, 8);
const tA = `hostclaim-a-${S}`, tB = `hostclaim-b-${S}`;
const HOST = `DC01-${S}`;
let thirdId: string | undefined;

async function main() {
  const app = express();
  app.set("trust proxy", false);
  app.use(express.json({ limit: "1mb" }));
  const { registerRoutes } = await import("../server/routes");
  await registerRoutes(app as any);
  const server = app.listen(0);
  await new Promise<void>((r) => server.once("listening", () => r()));
  const port = (server.address() as any).port;
  const { storage } = await import("../server/storage");
  const cd = await import("../server/containmentDispatch");

  const enroll = async (token: string, hostname: string) => {
    const res = await fetch(`http://127.0.0.1:${port}/api/agents/enroll`, {
      method: "POST", headers: { "Content-Type": "application/json", "X-Enrollment-Token": token },
      body: JSON.stringify({ hostname, platform: "linux", version: "1.0.0" }),
    });
    return { status: res.status, body: await res.json().catch(() => null) as any };
  };
  const agentRow = async (t: string, hostname: string, opts: { status?: string; minsAgo?: number | null; ip?: string | null; lastIp?: string | null; name?: string } = {}) => {
    const seen = opts.minsAgo === null ? null : new Date(Date.now() - (opts.minsAgo ?? 0) * 60_000);
    const r = await pool.query(
      `INSERT INTO agents (tenant_id, name, type, api_key_hash, hostname, status, last_seen, ip_address, last_ip_address, config)
       VALUES ($1,$2,'endpoint',$3,$4,$5,$6,$7,$8,'{"enableActiveResponse":true}') RETURNING id`,
      [t, opts.name ?? `${hostname}-${randomBytes(3).toString("hex")}`, randomBytes(16).toString("hex"), hostname, opts.status ?? "active", seen, opts.ip ?? null, opts.lastIp ?? null]);
    return r.rows[0].id as string;
  };
  const actionsFor = async (agentId: string, type: string) =>
    (await pool.query(`SELECT id FROM agent_actions WHERE agent_id = $1 AND action_type = $2`, [agentId, type])).rows.length;

  try {
    for (const [t, n] of [[tA, "A"], [tB, "B"]]) await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [t, `Host claim ${n} ${S}`, `${t}@example.test`]);
    const { token, plaintext } = await storage.createAgentEnrollmentToken({ tenantId: tA, name: `gate ${S}`, expiresInDays: 1, maxUses: 10 });
    const { plaintext: plainB } = await storage.createAgentEnrollmentToken({ tenantId: tB, name: `gate B ${S}`, expiresInDays: 1 });
    const uses = async () => (await pool.query(`SELECT use_count FROM agent_enrollment_tokens WHERE id = $1`, [(token as any).id])).rows[0].use_count as number;

    console.log("\n── 1. a hostname a live agent holds cannot be enrolled again ──");
    const first = await enroll(plaintext, HOST);
    ok(first.status === 201 && first.body?.agentId, `the real host enrols  [${first.status}]`);
    const realId = first.body?.agentId as string;
    const before = await uses();
    for (const claim of [HOST, HOST.toLowerCase(), `${HOST.toUpperCase()}.`]) {
      const dup = await enroll(plaintext, claim);
      ok(dup.status === 409, `enrolling '${claim}' while the real one is live is refused  [${dup.status}]`);
      if (claim === HOST) ok(/revoke or remove the old agent/i.test(dup.body?.message ?? "") && dup.body?.code === "hostname_in_use", "…with a message that says what to do");
    }
    ok(await uses() === before, `a refused enrolment does not spend a token use  [${before} → ${await uses()}]`);
    const audit = await pool.query(`SELECT severity, details FROM security_audit_events WHERE tenant_id = $1 AND event_type = 'agent_enroll_hostname_in_use'`, [tA]);
    ok(audit.rows.length === 3 && audit.rows.every((r: any) => r.severity === "high" && JSON.stringify(r.details).includes(realId)), `each refusal is a security audit event naming the agent that holds the name  [${audit.rows.length}]`);
    ok((await pool.query(`SELECT 1 FROM agents WHERE tenant_id = $1 AND lower(hostname) LIKE $2`, [tA, `${HOST.toLowerCase()}%`])).rows.length === 1, "…and no second agent row was created");

    console.log("\n── 2. a re-imaged host enrols once the old agent is retired; another tenant is no obstacle ──");
    const other = await enroll(plainB, HOST);
    ok(other.status === 201, `another tenant enrols the same hostname  [${other.status}]`);
    // Silence alone no longer releases the name (an offline host's name was
    // the remaining hijack — tests/agent-offline-hostname-needs-admin-to-reenrol.test.ts).
    await pool.query(`UPDATE agents SET last_seen = now() - interval '10 minutes', last_heartbeat_at = NULL WHERE id = $1`, [realId]);
    const silent = await enroll(plaintext, HOST);
    ok(silent.status === 409, `an old agent silent past the live window still holds its hostname  [${silent.status}]`);
    await pool.query(`UPDATE agents SET status = 'revoked', revoked_at = now() WHERE id = $1`, [realId]);
    const third = await enroll(plaintext, HOST);
    thirdId = third.body?.agentId;
    ok(third.status === 201, `once an admin revokes the old agent the re-imaged host enrols  [${third.status}]`);

    console.log("\n── 3. two live agents claiming a host: containment reaches both ──");
    const H2 = `web07-${S}`;
    const real = await agentRow(tA, H2, { minsAgo: 1 });
    const fake = await agentRow(tA, H2.toUpperCase(), { minsAgo: 0 }); // enrolled before the check existed
    const iso = await cd.dispatchContainment(tA, "isolate_host", H2, { reason: "gate", requestedBy: null });
    ok(iso.effected && iso.via === "agent", `isolate_host is effected via the agent tier  [${iso.via}]`);
    ok(await actionsFor(real, "isolate_host") === 1 && await actionsFor(fake, "isolate_host") === 1, "…queued on BOTH agents that claim the host, not only the freshest");
    ok(iso.agentIds?.length === 2 && /all 2/.test(iso.detail) && /remove or disable/.test(iso.detail), `…and the result says so  [${iso.detail.slice(0, 120)}]`);
    const amb = await pool.query(`SELECT 1 FROM security_audit_events WHERE tenant_id = $1 AND event_type = 'agent_target_ambiguous'`, [tA]);
    ok(amb.rows.length >= 1, "…and it is a security audit event");
    const kp = await cd.dispatchHostAgentAction(tA, H2, "kill_process", { pid: 4242 }, { reason: "gate" });
    ok(kp.effected && await actionsFor(real, "kill_process") === 1 && await actionsFor(fake, "kill_process") === 1, "kill_process is queued on both as well");
    const listed = await cd.listContainments(tA);
    const rec = listed.active.find((r) => r.target === H2 && r.verb === "isolate_host");
    const undoer = randomUUID();
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Gate','User',$3,'admin')`, [undoer, `${undoer}@example.test`, tA]);
    const undo = rec ? await cd.undoContainment({ tenantId: tA, id: rec.id, userId: undoer }) : null;
    ok(undo?.ok && await actionsFor(real, "unisolate_host") === 1 && await actionsFor(fake, "unisolate_host") === 1, `the undo is queued on both agents  [${undo && !undo.ok ? undo.message : ""}]`);

    console.log("\n── 4. a live query to an ambiguous host is refused ──");
    const q = await cd.findLiveAgentForHost(tA, H2);
    ok(q.agent === null && q.detail.includes(real) && q.detail.includes(fake), `no agent is chosen, and the refusal names both  [${q.detail.slice(0, 100)}]`);
    const one = await cd.findLiveAgentForHost(tA, `${HOST}`);
    ok(!!thirdId && one.agent?.id === thirdId, "a host one live agent claims is answered by that agent");

    console.log("\n── 5. a shared NAT address picks no agent ──");
    const nat = `198.51.100.${Math.floor(Math.random() * 200) + 20}`;
    const n1 = await agentRow(tA, `nat-a-${S}`, { lastIp: nat }); const n2 = await agentRow(tA, `nat-b-${S}`, { lastIp: nat });
    const natIso = await cd.dispatchContainment(tA, "isolate_host", nat, { reason: "gate" });
    ok(await actionsFor(n1, "isolate_host") === 0 && await actionsFor(n2, "isolate_host") === 0, `isolating a NAT address isolates none of the hosts behind it  [${natIso.detail.slice(0, 80)}]`);
    const selfIp = `203.0.113.${Math.floor(Math.random() * 200) + 20}`;
    const own = await agentRow(tA, `own-${S}`, { ip: selfIp, lastIp: nat });
    await cd.dispatchContainment(tA, "isolate_host", selfIp, { reason: "gate" });
    ok(await actionsFor(own, "isolate_host") === 1, "an agent's own reported address still locates it");

    console.log("\n── 6. never-heartbeating look-alikes do not hide the live agent ──");
    const H3 = `db02-${S}`;
    for (let i = 0; i < 55; i++) await agentRow(tA, `${H3}-x${i}`, { minsAgo: null, name: `${H3}-decoy-${i}` });
    const live = await agentRow(tA, H3, { minsAgo: 0 });
    const kp3 = await cd.dispatchHostAgentAction(tA, H3, "kill_process", { pid: 1 }, { reason: "gate" });
    ok(kp3.effected && kp3.agentId === live, `the live agent is found past 55 look-alikes  [${kp3.detail.slice(0, 80)}]`);
  } finally {
    server.close();
    for (const t of [tA, tB]) await purgeTenant(pool, t).catch(() => {});
    await pool.end().catch(() => {});
  }
}

main()
  .catch((e) => { failed++; failures.push(String(e?.stack ?? e)); console.error(e); })
  .finally(() => {
    console.log(`\n${failed === 0 ? "✅" : "❌"} agent-hostname-cannot-be-claimed-twice: ${passed} passed, ${failed} failed`);
    if (failed) { for (const x of failures) console.log(`  - ${x.split("\n")[0]}`); process.exit(1); }
    process.exit(0);
  });
