/** ExSIEM — release regression test. */
/**
 * A signed agent command binds its own id, its target, its content and its
 * expiry — and the same id never runs twice.
 *
 * The defect: the Ed25519 signature on an active-response action (and on a
 * live query) covered agentId | type | sorted params | createdAt | ttlSecs and
 * NOT the command's id. A signed command captured once could be presented
 * again under another id — run a second time inside its TTL, or have its
 * result reported against another action — and still verify. Nothing on the
 * agent remembered which ids it had already run.
 *
 * The fix: version 2 (server/agentCommandSigning.ts, agent/exsiem-actions.js
 * verifyCommandV2) signs {kind, id, agentId, type, params, createdAt, ttlSecs,
 * expiresAt}; a current agent REQUIRES it and refuses v1; the server sends v1
 * beside it so agents already installed keep working; and the agent claims
 * each id in a persisted ledger before it runs.
 *
 * What this gate proves:
 *   1. round trip: what the server signs, the agent verifies (action + query)
 *   2. tampering with id, agent id, type, params, createdAt, ttl, expiresAt or
 *      kind is refused
 *   3. an expired command (by its signed expiry, or past the agent's local
 *      cap) and a future-dated one are refused
 *   4. a new agent refuses a v1-only command — no downgrade
 *   5. an OLD agent (the 1.29.x v1 check, reproduced below) still verifies the
 *      v1 signature the new server sends beside v2 for the same row; both
 *      pending routes send both
 *   6. the ledger: claimed once, persisted across a restart, re-reports the
 *      first outcome, expires its ids, refuses when full
 *   7. a real agent process: runs an action, refuses the same signature under
 *      another id, refuses v1-only, and after a RESTART re-reports — does not
 *      re-run — the redelivered id
 *
 * Run: npx tsx tests/agent-command-signature-binds-id.test.ts
 */

process.env.FIELD_ENCRYPTION_KEY ||= "gate-master-key-0123456789abcdef0123456789abcdef";
process.env.SESSION_SECRET ||= "gate-session-secret-0123456789abcdef";
process.env.EXSIEM_OFFLINE ||= "true";

import { createServer, type IncomingMessage, type ServerResponse } from "http";
import { spawn, type ChildProcess } from "child_process";
import { createRequire } from "module";
import { createPublicKey, verify as edVerify } from "crypto";
import { copyFileSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "fs";
import { tmpdir } from "os";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const AGENT_SRC = join(ROOT, "agent");
const requireCjs = createRequire(import.meta.url);

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✅ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ❌ ${msg}`); }
}
function section(n: string) { console.log(`\n── ${n} ──`); }
/** Call something that may not exist on the code under test; a throw is a failure, not a crash. */
function attempt<T>(fn: () => T): T | undefined { try { return fn(); } catch (e: any) { console.log(`     (threw: ${e?.message ?? e})`); return undefined; } }

const { agentSigningPublicKeyBase64 } = await import("../server/agentSigning");
const activeResponse: any = await import("../server/activeResponse");
const liveQueryServer: any = await import("../server/liveQuery");
const resolvedCommandSigning: any = await import("../server/agentCommandSigning").catch((e) => { console.log(`     (server/agentCommandSigning: ${e?.message ?? e})`); return {}; });
const { RUNTIME_JS } = await import("../server/agentInstaller");

const actions = requireCjs("../agent/exsiem-actions.js");
const livequery = requireCjs("../agent/exsiem-livequery.js");

const SERVER_KEY = agentSigningPublicKeyBase64();
const AGENT = "agent-7f3a";
const signV2 = (input: any) => attempt(() => resolvedCommandSigning.signAgentCommandV2(input)) ?? {};

/** What GET /api/agents/actions/pending sends for one stored row — v1 and v2. */
function actionWire(row: { id: string; agentId: string; actionType: string; params: any; createdAt: Date; ttlSecs: number }) {
  return {
    id: row.id, actionType: row.actionType, params: row.params, reason: "gate", ttlSecs: row.ttlSecs,
    createdAt: row.createdAt.toISOString(),
    signature: activeResponse.computeActionSignature({ agentId: row.agentId, actionType: row.actionType, params: row.params, createdAt: row.createdAt, ttlSecs: row.ttlSecs }),
    sigEd25519: activeResponse.computeActionSigEd25519({ agentId: row.agentId, actionType: row.actionType, params: row.params, createdAt: row.createdAt, ttlSecs: row.ttlSecs }),
    ...signV2({ kind: "action", id: row.id, agentId: row.agentId, type: row.actionType, params: row.params, createdAt: row.createdAt, ttlSecs: row.ttlSecs }),
  };
}
function queryWire(row: { id: string; agentId: string; queryType: string; params: any; createdAt: Date; ttlSecs: number }) {
  return {
    id: row.id, queryType: row.queryType, params: row.params, ttlSecs: row.ttlSecs,
    createdAt: row.createdAt.toISOString(),
    signature: liveQueryServer.computeQuerySignature({ agentId: row.agentId, queryType: row.queryType, params: row.params, createdAt: row.createdAt, ttlSecs: row.ttlSecs }),
    sigEd25519: liveQueryServer.computeQuerySigEd25519({ agentId: row.agentId, queryType: row.queryType, params: row.params, createdAt: row.createdAt, ttlSecs: row.ttlSecs }),
    ...signV2({ kind: "query", id: row.id, agentId: row.agentId, type: row.queryType, params: row.params, createdAt: row.createdAt, ttlSecs: row.ttlSecs }),
  };
}
const verifyAction = (wire: any, agentId = AGENT, opts?: any) => attempt(() => actions.verifyActionEd25519(wire, agentId, SERVER_KEY, opts)) ?? { ok: false, reason: "threw" };
const verifyQuery = (wire: any, agentId = AGENT, opts?: any) => attempt(() => livequery.verifyQueryEd25519(wire, agentId, SERVER_KEY, opts)) ?? { ok: false, reason: "threw" };

const created = new Date();
const row = { id: "6b0c2a7e-0d1e-4c55-9a51-000000000001", agentId: AGENT, actionType: "kill_process", params: { pid: 4242, note: { b: 1, a: [2, 1] } }, createdAt: created, ttlSecs: 900 };
const wire = actionWire(row);
const qrow = { id: "6b0c2a7e-0d1e-4c55-9a51-0000000000q1", agentId: AGENT, queryType: "file", params: { path: "/etc/hosts" }, createdAt: created, ttlSecs: 300 };
const qwire = queryWire(qrow);

// ───────────────────────────── 1. round trip
section("1. what the server signs, the agent verifies");
{
  ok(typeof (wire as any).sigEd25519V2 === "string" && Buffer.from((wire as any).sigEd25519V2, "base64").length === 64,
    "a pending action carries sigEd25519V2, a 64-byte Ed25519 signature");
  ok((wire as any).expiresAt === new Date(created.getTime() + 900_000).toISOString(), "…and expiresAt = createdAt + ttlSecs, signed with it");
  ok(verifyAction(wire).ok === true, "the agent verifies a server-signed action bound to its own id");
  ok(typeof (qwire as any).sigEd25519V2 === "string" && verifyQuery(qwire).ok === true, "the same for a live query");
  // Params arrive through JSON (key order of the stored jsonb); v2 is canonical at every depth.
  const reordered = { ...wire, params: { note: { a: [2, 1], b: 1 }, pid: 4242 } };
  ok(verifyAction(reordered).ok === true, "nested params in another key order still verify (canonical at every depth)");
}

// ───────────────────────────── 2. tampering
section("2. tampering with any bound field is refused");
{
  const cases: Array<[string, any, string?]> = [
    ["the action id (replay of a captured action under another id)", { ...wire, id: "6b0c2a7e-0d1e-4c55-9a51-000000000002" }],
    ["the target agent (signed for another endpoint)", wire, "agent-other"],
    ["the action type", { ...wire, actionType: "isolate_host" }],
    ["the params", { ...wire, params: { pid: 1 } }],
    ["a nested param", { ...wire, params: { pid: 4242, note: { b: 2, a: [2, 1] } } }],
    ["createdAt", { ...wire, createdAt: new Date(created.getTime() + 1).toISOString() }],
    ["ttlSecs", { ...wire, ttlSecs: 3600 }],
    ["expiresAt (stretched expiry)", { ...wire, expiresAt: new Date(created.getTime() + 3_000_000).toISOString() }],
  ];
  for (const [what, w, agentId] of cases) {
    const v = verifyAction(w, agentId ?? AGENT);
    ok(v.ok === false && /does not verify/.test(v.reason ?? ""), `tampered ${what} -> refused (${v.reason})`);
  }
  const qOther = verifyQuery({ ...qwire, id: "6b0c2a7e-0d1e-4c55-9a51-0000000000q2" });
  ok(qOther.ok === false, `a live query presented under another id -> refused (${qOther.reason})`);
  const cross = verifyQuery({ ...qwire, queryType: wire.actionType, params: wire.params, id: wire.id, createdAt: wire.createdAt, ttlSecs: wire.ttlSecs, expiresAt: (wire as any).expiresAt, sigEd25519V2: (wire as any).sigEd25519V2 });
  ok(cross.ok === false, "an action's signature presented as a query (other kind) -> refused");
  ok(verifyAction({ ...wire, id: undefined }).ok === false, "an action with no id -> refused");
  ok(verifyAction({ ...wire, sigEd25519V2: "!!" }).ok === false && verifyAction(null).ok === false, "malformed signature / non-object -> refused, never a throw");
}

// ───────────────────────────── 3. expiry
section("3. expiry is enforced from the signed fields");
{
  const at = (ms: number) => ({ now: created.getTime() + ms });
  ok(verifyAction(wire, AGENT, at(899_000)).ok === true, "inside its signed expiry -> accepted");
  const exp = verifyAction(wire, AGENT, at(900_000));
  ok(exp.ok === false && /expired/.test(exp.reason ?? ""), `at its signed expiry -> refused (${exp.reason})`);
  const long = actionWire({ ...row, ttlSecs: 86400 });
  const capped = verifyAction(long, AGENT, at(3_600_000));
  ok(verifyAction(long, AGENT, at(3_599_000)).ok === true && capped.ok === false && /expired/.test(capped.reason ?? ""),
    "a server-signed 24h TTL is still capped at the agent's local 1h");
  const future = actionWire({ ...row, createdAt: new Date(Date.now() + 60 * 60_000) });
  const fv = verifyAction(future);
  ok(fv.ok === false && /future/.test(fv.reason ?? ""), `a command dated an hour ahead -> refused (${fv.reason})`);
  const qexp = verifyQuery(qwire, AGENT, at(300_000));
  ok(qexp.ok === false && /expired/.test(qexp.reason ?? ""), "a live query past its signed expiry -> refused");
}

// ───────────────────────────── 4. no downgrade
section("4. a current agent refuses a v1-only command");
{
  const v1only: any = { ...wire }; delete v1only.sigEd25519V2; delete v1only.expiresAt;
  const v = verifyAction(v1only);
  ok(v.ok === false && /version-1/.test(v.reason ?? "") && /version-2/.test(v.reason ?? ""),
    `an action carrying only sigEd25519 (v1) is refused, saying why (${v.reason})`);
  const q1: any = { ...qwire }; delete q1.sigEd25519V2; delete q1.expiresAt;
  ok(verifyQuery(q1).ok === false, "…and so is a v1-only live query");
  // A v1 signature cannot be passed off as v2 either.
  ok(verifyAction({ ...wire, sigEd25519V2: wire.sigEd25519 }).ok === false, "the v1 signature placed in the v2 field does not verify");
}

// ───────────────────────────── 5. old agents keep working
section("5. an agent installed before v2 still verifies what a new server sends");
{
  // The check every agent up to 1.29.7 runs (agent/exsiem-actions.js as it
  // shipped): agentId | type | sorted top-level params | createdAt as sent | ttlSecs,
  // over `sigEd25519`, ignoring any field it does not know.
  const oldAgentVerifies = (w: any, agentId: string, kind: "action" | "query") => {
    const sorted: Record<string, unknown> = {};
    for (const k of Object.keys(w.params || {}).sort()) sorted[k] = w.params[k];
    const canonical = [agentId, kind === "query" ? w.queryType : w.actionType, JSON.stringify(sorted), String(w.createdAt), String(w.ttlSecs)].join("|");
    try {
      return edVerify(null, Buffer.from(canonical, "utf8"), createPublicKey({ key: Buffer.from(SERVER_KEY, "base64"), format: "der", type: "spki" }), Buffer.from(w.sigEd25519, "base64"));
    } catch { return false; }
  };
  ok(oldAgentVerifies(JSON.parse(JSON.stringify(wire)), AGENT, "action"), "an old agent verifies the v1 signature on the action the new server delivers");
  ok(oldAgentVerifies(JSON.parse(JSON.stringify(qwire)), AGENT, "query"), "…and on a live query");
  const routes = readFileSync(join(ROOT, "server/routes.ts"), "utf8");
  const actionRoute = routes.slice(routes.indexOf('app.get("/api/agents/actions/pending"'), routes.indexOf('app.post("/api/agents/actions/:actionId/result"'));
  const queryRoute = routes.slice(routes.indexOf('app.get("/api/agents/queries/pending"'), routes.indexOf('res.json({ queries: out })'));
  ok(/sigEd25519: computeActionSigEd25519\(/.test(actionRoute) && /\.\.\.signAgentCommandV2\(\{ kind: "action", id: action\.id, agentId: action\.agentId, type: action\.actionType,/.test(actionRoute),
    "GET /api/agents/actions/pending sends BOTH sigEd25519 (v1) and the v2 fields, v2 bound to the row's id");
  ok(/sigEd25519: computeQuerySigEd25519\(/.test(queryRoute) && /\.\.\.signAgentCommandV2\(\{ kind: "query", id: query\.id, agentId: query\.agentId, type: query\.queryType,/.test(queryRoute),
    "GET /api/agents/queries/pending sends both as well");
}

// ───────────────────────────── 6. the ledger
section("6. the executed-command ledger");
{
  const dir = mkdtempSync(join(tmpdir(), "exsiem-ledger-"));
  const statePath = join(dir, "agent-executed-actions.json");
  let clock = created.getTime();
  try {
    const mk = (extra: any = {}) => attempt(() => actions.createCommandLedger({ statePath, now: () => clock, ...extra }));
    const a = mk();
    ok(!!a, "agent/exsiem-actions.js exports createCommandLedger");
    if (a) {
      const exp = created.getTime() + 900_000;
      ok(a.claim(wire, exp).ok === true, "the first claim of an id succeeds");
      const second = a.claim(wire, exp);
      ok(second.ok === false && !!second.entry, "a second claim of the same id is refused, before it has an outcome");
      a.settle(wire.id, { status: "completed", result: { message: "killed 4242" } });
      ok(existsSync(statePath) && JSON.parse(readFileSync(statePath, "utf8")).entries[wire.id], "the claim is persisted to disk");
      const restarted = mk();
      const after = restarted.claim(wire, exp);
      ok(after.ok === false && after.entry?.outcome?.result?.message === "killed 4242",
        "after a restart the id is still refused and the first outcome is there to re-report");
      ok(restarted.claim({ ...wire, id: "another-id" }, exp).ok === true, "a different id is unaffected");
      clock = created.getTime() + 3_600_000 + 5 * 60_000 + 1;
      const late = mk();
      late.claim({ ...wire, id: "late-id", createdAt: new Date(clock).toISOString() }, clock + 60_000);
      ok(late.lookup(wire.id) === null, "an id is forgotten only once the command could no longer pass the expiry check anyway");
      const small = attempt(() => actions.createCommandLedger({ now: () => clock, maxEntries: 2 }));
      small.claim({ ...wire, id: "x1", createdAt: new Date(clock).toISOString() }, clock + 1000);
      small.claim({ ...wire, id: "x2", createdAt: new Date(clock).toISOString() }, clock + 1000);
      const full = small.claim({ ...wire, id: "x3", createdAt: new Date(clock).toISOString() }, clock + 1000);
      ok(full.ok === false && /full/.test(full.reason ?? ""), "a full ledger refuses a new id rather than forgetting a live one");
      const big = attempt(() => actions.createCommandLedger({ now: () => clock }));
      big.claim({ ...wire, id: "big" }, clock + 1000);
      big.settle("big", { status: "completed", rows: "x".repeat(200_000) });
      ok(big.lookup("big")?.outcome === undefined && big.lookup("big")?.outcomeDropped === true, "an outcome too large to keep is dropped, the id still recorded");
    }
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

// ───────────────────────────── 7. a real agent
section("7. a real agent process, across a restart");
{
  interface Mock { pending: any[]; results: Array<{ id: string; status: string; message: string }>; }
  const startMock = (state: Mock) => {
    const server = createServer((req: IncomingMessage, res: ServerResponse) => {
      const url = (req.url ?? "").split("?")[0];
      let body = "";
      req.on("data", (c) => { body += c; });
      req.on("end", () => {
        const json = (o: any) => { res.writeHead(200, { "Content-Type": "application/json" }); res.end(JSON.stringify(o)); };
        if (url === "/api/agents/register" || url === "/api/agents/heartbeat") return json({ message: "ok", agentId: AGENT });
        if (url === "/api/agents/actions/pending") { const out = state.pending; state.pending = []; return json({ actions: out }); }
        if (url.startsWith("/api/agents/actions/") && url.endsWith("/result")) {
          try { const p = JSON.parse(body || "{}"); state.results.push({ id: decodeURIComponent(url.split("/")[4]), status: p.status, message: p.result?.message ?? "" }); } catch {}
          return json({ ok: true });
        }
        return json({});
      });
    });
    return new Promise<{ port: number; close: () => Promise<void> }>((resolve) => {
      server.listen(0, "127.0.0.1", () => resolve({ port: (server.address() as any).port, close: () => new Promise<void>((r) => server.close(() => r())) }));
    });
  };
  const runAgent = async (port: number, dir: string, until: () => boolean) => {
    const child: ChildProcess = spawn(process.execPath, ["exsiem-agent.js"], {
      cwd: dir,
      env: {
        ...process.env,
        EXSIEM_URL: `http://127.0.0.1:${port}`, EXSIEM_API_KEY: "exs_testonlykey_notasecret", EXSIEM_AGENT_NAME: "replay-probe",
        ACTION_POLL_SECS: "1", EXSIEM_SERVICE_MANAGED: "1",
        ENABLE_FIM: "false", ENABLE_SCA: "false", ENABLE_INVENTORY: "false", ENABLE_ROOTCHECK: "false", ENABLE_NETWORK_MONITOR: "false",
        ENABLE_ACTIVE_RESPONSE: "true", ENABLE_REMOTE_UPGRADE: "false",
      },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let out = "";
    child.stdout?.on("data", (d) => { out += d.toString(); });
    child.stderr?.on("data", (d) => { out += d.toString(); });
    await new Promise<void>((resolve) => {
      const started = Date.now();
      const tick = setInterval(() => { if (until() || Date.now() - started > 40_000) { clearInterval(tick); resolve(); } }, 300);
      child.on("exit", () => { clearInterval(tick); resolve(); });
    });
    await new Promise((r) => setTimeout(r, 1000));
    try { child.kill("SIGKILL"); } catch {}
    return out;
  };

  // The action kills a process this gate owns, so "ran" is observable and harmless.
  const victim = spawn("sleep", ["300"], { stdio: "ignore" });
  const victimExit = new Promise<string | null>((r) => victim.on("exit", (_c, sig) => r(sig)));
  const kill = actionWire({ id: "6b0c2a7e-0d1e-4c55-9a51-00000000k111", agentId: AGENT, actionType: "kill_process", params: { pid: victim.pid! }, createdAt: new Date(), ttlSecs: 900 });
  const replayed = { ...kill, id: "6b0c2a7e-0d1e-4c55-9a51-00000000k222" };            // same signatures, another id
  const v1only: any = { ...kill, id: "6b0c2a7e-0d1e-4c55-9a51-00000000k333" }; delete v1only.sigEd25519V2; delete v1only.expiresAt;
  const dir = mkdtempSync(join(tmpdir(), "exsiem-replay-agent-"));
  for (const name of RUNTIME_JS) copyFileSync(join(AGENT_SRC, name), join(dir, name));
  writeFileSync(join(dir, "agent-config.json"), JSON.stringify({ serverSigningKey: SERVER_KEY }));
  const state: Mock = { pending: [kill, replayed, v1only], results: [] };
  const mock = await startMock(state);
  try {
    await runAgent(mock.port, dir, () => state.results.length >= 3);
    const sig = await Promise.race([victimExit, new Promise<string>((r) => setTimeout(() => r("still running"), 3000))]);
    const first = state.results.find((r) => r.id === kill.id);
    ok(first?.status === "completed" && typeof sig === "string" && sig.startsWith("SIG"), `the signed action ran: the target process was killed (${sig}; result ${first?.status}: ${first?.message})`);
    const rep = state.results.find((r) => r.id === replayed.id);
    ok(rep?.status === "failed" && /^refused: .*does not verify/.test(rep.message), `the same signatures under another id are refused (${rep?.message})`);
    const old = state.results.find((r) => r.id === v1only.id);
    ok(old?.status === "failed" && /^refused: .*version-1/.test(old.message), `a v1-only action is refused by this agent (${old?.message})`);
    ok(existsSync(join(dir, "agent-executed-actions.json")), "the executed id is in agent-executed-actions.json");

    // Restart; the server redelivers the SAME action (lost result report, or a replay).
    state.pending = [kill]; state.results = [];
    const out2 = await runAgent(mock.port, dir, () => state.results.length >= 1);
    const again = state.results.find((r) => r.id === kill.id);
    ok(again?.status === first?.status && again?.message === first?.message && /already run by this agent; re-reporting/.test(out2),
      `after a restart the redelivered id is NOT run again — its first outcome is re-reported (${again?.status}: ${again?.message})`);
  } finally {
    try { victim.kill("SIGKILL"); } catch {}
    await mock.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

console.log(`\n═══════════════════════════════════════════════════`);
console.log(`  Agent command signature binds id: ${passed} passed, ${failed} failed`);
console.log(`═══════════════════════════════════════════════════`);
if (failed > 0) { failures.forEach((f) => console.log(`  ❌ ${f}`)); process.exit(1); }
console.log("\n✅ All agent command signature tests passed!");
process.exit(0);
