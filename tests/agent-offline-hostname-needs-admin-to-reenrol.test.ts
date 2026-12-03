/** ExSIEM — release regression test. */
/**
 * A fleet enrollment token could take over an OFFLINE host's name.
 *
 * Enrolment refused a hostname only while the agent holding it was live (in
 * contact within the 5-minute containment window). With the real dc01 off for
 * longer than that, anyone holding the shared token enrolled "dc01", became
 * the only live match, and received dc01's isolate_host / kill_process / live
 * queries (and its inventory reconciled dc01's findings).
 *
 * Now any agent of the tenant that an administrator has not retired (revoked,
 * decommissioning, uninstalled) holds its hostname, live or not; enrolment
 * under it answers 409 until an admin revokes or removes the old agent.
 *
 * WHAT THIS CHECKS, through the real routes (enroll, register, revoke,
 * Uninstall & remove, delete) and the real containment dispatcher against a
 * real database:
 *   a. real host offline for 2 hours → a new enrolment under its name is 409,
 *      creates no agent, spends no token use, is a security audit event, and
 *      an isolate_host for that host is queued on no agent; a disabled
 *      (inactive) holder holds the name too;
 *   b. after an admin revokes the old agent, the same enrolment succeeds, the
 *      new agent registers, and isolate_host / kill_process go to the new
 *      agent only; the old key is refused. Uninstall & remove
 *      (decommissioning) and deleting the record of a gone machine release the
 *      name as well;
 *   c. the existing agent re-registering with its own key (a restart or an
 *      upgrade) keeps working while the name is held — before and after the
 *      refused claim — and is then the agent containment reaches;
 *   d. another tenant's agent of the same hostname is no obstacle;
 *   e. eight simultaneous enrolments of one hostname nobody holds yet create
 *      exactly one agent (201), the rest 409 — the check and the insert run
 *      under one per-(tenant, hostname) advisory lock.
 *
 * Shown to fail: with the guard's query restricted to live agents again
 * (status = 'active' AND seen within the live window), (a) goes red: 201
 * instead of 409, a second agent created, the impostor gets the isolation.
 * With the advisory lock removed from createUnderHostnameHold, (e) goes red:
 * several of the eight simultaneous enrolments are created.
 *
 * Run: DATABASE_URL=… npx tsx tests/agent-offline-hostname-needs-admin-to-reenrol.test.ts
 */
import express from "express";
import pg from "pg";
import { randomBytes, randomUUID } from "node:crypto";
import { purgeTenant } from "./_tenant-cleanup";

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) { console.error("DATABASE_URL must be set — this gate drives the real enroll / register / revoke routes and the dispatcher against a real database."); process.exit(1); }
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

const pool = new pg.Pool({ connectionString: DATABASE_URL, max: 4 });
const S = randomUUID().slice(0, 8);
const tA = `offhost-a-${S}`, tB = `offhost-b-${S}`;
const admin = randomUUID();

async function main() {
  const app = express();
  app.set("trust proxy", false);
  app.use(express.json({ limit: "1mb" }));
  // An admin session for the console routes; the machine routes ignore it.
  app.use((req: any, _res, next) => {
    req.session = { nativeUserId: admin, loginAt: Date.now(), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
    next();
  });
  const { registerRoutes } = await import("../server/routes");
  await registerRoutes(app as any);
  const server = app.listen(0, "127.0.0.1");
  await new Promise<void>((r) => server.once("listening", () => r()));
  const base = `http://127.0.0.1:${(server.address() as any).port}`;
  const { storage } = await import("../server/storage");
  const cd = await import("../server/containmentDispatch");

  const call = async (method: string, path: string, body?: unknown, headers: Record<string, string> = {}) => {
    const res = await fetch(`${base}${path}`, {
      method, headers: { "Content-Type": "application/json", "x-requested-with": "XMLHttpRequest", ...headers },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    return { status: res.status, body: await res.json().catch(() => null) as any };
  };
  const enroll = (token: string, hostname: string) =>
    call("POST", "/api/agents/enroll", { hostname, platform: "linux", version: "1.0.0" }, { "X-Enrollment-Token": token });
  const register = (apiKey: string, hostname: string) =>
    call("POST", "/api/agents/register", { hostname, platform: "linux", version: "1.0.1" }, { Authorization: `Bearer ${apiKey}` });
  const goOffline = (id: string) =>
    pool.query(`UPDATE agents SET last_seen = now() - interval '2 hours', last_heartbeat_at = now() - interval '2 hours' WHERE id = $1`, [id]);
  const actionsFor = async (agentId: string, type: string) =>
    (await pool.query(`SELECT id FROM agent_actions WHERE agent_id = $1 AND action_type = $2`, [agentId, type])).rows.length;
  const rowsNamed = async (t: string, host: string) =>
    (await pool.query(`SELECT id, status FROM agents WHERE tenant_id = $1 AND lower(hostname) = lower($2)`, [t, host])).rows as Array<{ id: string; status: string }>;

  try {
    for (const [t, n] of [[tA, "A"], [tB, "B"]]) await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [t, `Offline host ${n} ${S}`, `${t}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Gate','Admin',$3,'admin')`, [admin, `${admin}@example.test`, tA]);
    const { token, plaintext } = await storage.createAgentEnrollmentToken({ tenantId: tA, name: `gate ${S}`, expiresInDays: 1, maxUses: 40 });
    const { plaintext: plainB } = await storage.createAgentEnrollmentToken({ tenantId: tB, name: `gate B ${S}`, expiresInDays: 1 });
    const uses = async () => (await pool.query(`SELECT use_count FROM agent_enrollment_tokens WHERE id = $1`, [(token as any).id])).rows[0].use_count as number;

    const HOST = `DC01-${S}`;
    console.log("\n── a. an offline host's name cannot be taken by a new enrolment ──");
    const real = await enroll(plaintext, HOST);
    ok(real.status === 201 && real.body?.apiKey, `the real host enrols  [${real.status}]`);
    const realId = real.body?.agentId as string, realKey = real.body?.apiKey as string;
    await goOffline(realId);
    const before = await uses();
    for (const claim of [HOST, HOST.toLowerCase(), `${HOST}.`]) {
      const imp = await enroll(plaintext, claim);
      ok(imp.status === 409 && imp.body?.code === "hostname_in_use", `enrolling '${claim}' while the real one has been offline 2h is refused  [${imp.status}]`);
      if (claim === HOST) {
        ok(!imp.body?.apiKey, "…and no agent key is issued");
        ok(/revoke or remove the old agent/i.test(imp.body?.message ?? ""), "…with a message telling the operator how to proceed");
        ok(!String(imp.body?.message ?? "").includes(realId), "…without naming the holding agent to the token holder");
      }
    }
    ok((await rowsNamed(tA, HOST)).length === 1, "no second agent row exists for the host");
    ok(await uses() === before, `a refused enrolment spends no token use  [${before} → ${await uses()}]`);
    const audit = await pool.query(`SELECT details FROM security_audit_events WHERE tenant_id = $1 AND event_type = 'agent_enroll_hostname_in_use'`, [tA]);
    ok(audit.rows.length === 3 && audit.rows.every((r: any) => JSON.stringify(r.details).includes(realId)), `each refusal is a security audit event naming the holder  [${audit.rows.length}]`);
    const iso0 = await cd.dispatchContainment(tA, "isolate_host", HOST, { reason: "gate", requestedBy: null });
    const queued0 = (await pool.query(`SELECT count(*)::int AS n FROM agent_actions a JOIN agents g ON g.id = a.agent_id WHERE g.tenant_id = $1 AND a.action_type = 'isolate_host'`, [tA])).rows[0].n;
    ok(iso0.via !== "agent" && queued0 === 0, `isolate_host for the offline host is queued on no agent  [via=${iso0.via}, queued=${queued0}]`);
    ok((await cd.findLiveAgentForHost(tA, HOST)).agent === null, "a live query for it finds no agent to answer");

    const H_DIS = `ws-disabled-${S}`;
    const dis = await enroll(plaintext, H_DIS);
    await pool.query(`UPDATE agents SET status = 'inactive' WHERE id = $1`, [dis.body?.agentId]);
    const disClaim = await enroll(plaintext, H_DIS);
    ok(disClaim.status === 409, `a disabled (inactive, not revoked) agent still holds its name  [${disClaim.status}]`);

    console.log("\n── c. the existing agent re-registering with its own key still works ──");
    const reg1 = await register(realKey, HOST);
    ok(reg1.status === 200 && reg1.body?.agentId === realId, `the real agent restarts and re-registers with its key  [${reg1.status}]`);
    const iso1 = await cd.dispatchContainment(tA, "isolate_host", HOST, { reason: "gate", requestedBy: null });
    ok(iso1.via === "agent" && iso1.agentId === realId && !iso1.agentIds && await actionsFor(realId, "isolate_host") === 1, `once back, containment reaches the real agent and only it  [${iso1.detail.slice(0, 90)}]`);
    const regUp = await register(realKey, HOST);
    ok(regUp.status === 200, `a second check-in (upgrade / restart) is accepted too  [${regUp.status}]`);
    ok((await rowsNamed(tA, HOST)).length === 1, "re-registration created no second agent");

    console.log("\n── b. after an admin retires the old agent, the host re-enrols and gets the actions ──");
    await goOffline(realId);
    const rv = await call("POST", `/api/agents/${realId}/revoke`);
    ok(rv.status === 200 && rv.body?.status === "revoked", `the admin revokes the old agent on the Agents page  [${rv.status}]`);
    const fresh = await enroll(plaintext, HOST);
    ok(fresh.status === 201 && fresh.body?.apiKey, `the re-imaged host now enrols under its name  [${fresh.status}]`);
    const newId = fresh.body?.agentId as string, newKey = fresh.body?.apiKey as string;
    const reg2 = await register(newKey, HOST);
    ok(reg2.status === 200 && reg2.body?.agentId === newId, `the new agent registers  [${reg2.status}]`);
    ok((await register(realKey, HOST)).status === 401, "the revoked old key is refused");
    const iso2 = await cd.dispatchContainment(tA, "isolate_host", HOST, { reason: "gate-2", requestedBy: null });
    ok(iso2.via === "agent" && iso2.agentId === newId && !iso2.agentIds, `isolate_host goes to the new agent  [${iso2.detail.slice(0, 90)}]`);
    ok(await actionsFor(newId, "isolate_host") === 1 && await actionsFor(realId, "isolate_host") === 1, "…and nothing more to the old one (its one action is from before the revoke)");
    const kp = await cd.dispatchHostAgentAction(tA, HOST, "kill_process", { pid: 4242 }, { reason: "gate" });
    ok(kp.effected && kp.agentId === newId && !kp.agentIds && await actionsFor(realId, "kill_process") === 0, "kill_process goes to the new agent only");
    const again = await enroll(plaintext, HOST);
    ok(again.status === 409, `and the NEW agent now holds the name in turn  [${again.status}]`);

    const H_UN = `app02-${S}`;
    const u1 = await enroll(plaintext, H_UN);
    await goOffline(u1.body?.agentId);
    ok((await enroll(plaintext, H_UN)).status === 409, "a second host's offline name is held");
    const un = await call("POST", `/api/agents/${u1.body?.agentId}/actions`, { actionType: "uninstall_agent", params: {}, reason: "machine re-imaged" });
    ok(un.status >= 200 && un.status < 300, `the admin chooses Uninstall & remove  [${un.status} ${un.body?.message ?? ""}]`);
    ok((await pool.query(`SELECT status FROM agents WHERE id = $1`, [u1.body?.agentId])).rows[0]?.status === "decommissioning", "…the old agent is decommissioning");
    ok((await enroll(plaintext, H_UN)).status === 201, "…and the reinstalled host enrols");

    const H_DEL = `kiosk03-${S}`;
    const d1 = await enroll(plaintext, H_DEL);
    await goOffline(d1.body?.agentId);
    ok((await enroll(plaintext, H_DEL)).status === 409, "a third host's offline name is held");
    const del = await call("DELETE", `/api/agents/${d1.body?.agentId}`);
    ok(del.status === 200, `the admin deletes the record of the machine that is gone  [${del.status} ${del.body?.message ?? ""}]`);
    ok((await enroll(plaintext, H_DEL)).status === 201, "…and the replacement enrols");

    console.log("\n── e. concurrent enrolments of one new hostname: exactly one wins ──");
    const H_RACE = `race-${S}`;
    const N = 8;
    const usesBeforeRace = await uses();
    const race = await Promise.all(Array.from({ length: N }, () => enroll(plaintext, H_RACE)));
    const codes = race.map((r) => r.status).sort();
    ok(race.filter((r) => r.status === 201).length === 1, `exactly one of ${N} simultaneous enrolments is created  [${codes.join(",")}]`);
    ok(race.filter((r) => r.status === 409 && r.body?.code === "hostname_in_use").length === N - 1, `…the other ${N - 1} are refused 409 hostname_in_use`);
    ok((await rowsNamed(tA, H_RACE)).length === 1, `…and one agent row exists  [${(await rowsNamed(tA, H_RACE)).length}]`);
    ok(await uses() === usesBeforeRace + 1, `…and the race spent one token use  [${usesBeforeRace} → ${await uses()}]`);

    console.log("\n── d. another tenant is unaffected ──");
    const other = await enroll(plainB, HOST);
    ok(other.status === 201, `tenant B enrols the same hostname while tenant A holds it  [${other.status}]`);
    const isoB = await cd.dispatchContainment(tB, "isolate_host", HOST, { reason: "gate-b", requestedBy: null });
    ok(isoB.agentId === other.body?.agentId && await actionsFor(newId, "isolate_host") === 1, "tenant B's containment reaches tenant B's agent and not tenant A's");
  } finally {
    server.close();
    for (const t of [tA, tB]) await purgeTenant(pool, t).catch(() => {});
    await pool.query(`DELETE FROM users WHERE id = $1`, [admin]).catch(() => {});
    await pool.end().catch(() => {});
  }
}

main()
  .catch((e) => { failed++; failures.push(String(e?.stack ?? e)); console.error(e); })
  .finally(() => {
    console.log(`\n${failed === 0 ? "✅" : "❌"} agent-offline-hostname-needs-admin-to-reenrol: ${passed} passed, ${failed} failed`);
    if (failed) { for (const x of failures) console.log(`  - ${x.split("\n")[0]}`); process.exit(1); }
    process.exit(0);
  });
