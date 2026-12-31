/**
 * The last two unsigned instruction channels from server to agent — live
 * queries and the config document — get the Ed25519 treatment actions got in
 * 2.1336.0.
 *
 * A pinned agent verified every upgrade manifest, add-on manifest and action
 * against the server's public key, and then ran whatever GET
 * /api/agents/queries/pending handed it (an HMAC it cannot check) and applied
 * whatever GET /api/agents/config returned (nothing at all) — on every
 * heartbeat, including the document that decides which of the other checks
 * are even switched on. Now:
 *   - a pending query carries `sigEd25519` (server/liveQuery.ts
 *     computeQuerySigEd25519) over the SAME canonical string the HMAC covers,
 *     and the agent verifies it bound to its OWN id before any collector runs
 *     (agent/exsiem-livequery.js verifyQueryEd25519);
 *   - the config body carries `sigEd25519` + `signingKeyId`
 *     (server/agentConfig.ts signAgentConfig) over
 *     agentId | config | sha256(canonical JSON, keys sorted at every depth) |
 *     configUpdatedAtMs, and the agent applies nothing that does not verify
 *     (agent/exsiem-actions.js verifyConfigEd25519), reporting the refusal as
 *     an agent-tamper event ONCE per document, not once per heartbeat.
 *
 * What this gate proves — server module signs, agent module verifies, and a
 * REAL agent process against a mock server where the behaviour lives there:
 *   1. queries: canonical bytes agree; signed verifies; unsigned / other key /
 *      tampered / other agent / widened TTL / malformed refused, never a throw
 *   2. config: the canonical JSON is the documented form (one fixture holds
 *      server and agent to it); signed verifies from the wire body; unsigned /
 *      other key / tampered / added key / other agent / other configUpdatedAt
 *      refused; the same instant spelled differently still verifies
 *   3. a real agent, key offered on first contact: a signed config is applied
 *      (it is what arms live query at all); a signed query runs and reports
 *      rows; unsigned, foreign, other-agent and tampered queries are refused
 *      with a failed result before execution
 *   4. a real agent, key pinned: an unsigned config is NOT applied, reported
 *      as agent-tamper `config-signature` exactly once across three pulls of
 *      the same document, and a second document signed by another key is
 *      reported once more (per document, not once ever)
 *   5. a real agent, no key anywhere: today's behaviour — the unsigned config
 *      applies, the unsigned query runs — and the agent says so once each
 *
 * Run: npx tsx tests/agent-signed-queries-config.test.ts
 * Scenario 4 waits for two real 60 s heartbeats (the cadence is not a knob),
 * so the file takes about three minutes.
 *
 * @needs-seconds 300
 */

process.env.FIELD_ENCRYPTION_KEY ||= "gate-master-key-0123456789abcdef0123456789abcdef";
process.env.SESSION_SECRET ||= "gate-session-secret-0123456789abcdef";
process.env.DATABASE_URL ||= "postgresql://unused:unused@127.0.0.1:1/unused";
process.env.EXSIEM_OFFLINE ||= "true";

import { createServer, type IncomingMessage, type ServerResponse } from "http";
import { spawn, type ChildProcess } from "child_process";
import { createRequire } from "module";
import { createHash, generateKeyPairSync, sign as edSign } from "crypto";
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
const sha256 = (s: string | Buffer) => createHash("sha256").update(s).digest("hex");

// A key that is NOT the server's — an impersonator, or a server after rotation.
function otherKey() {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const publicKeyBase64 = publicKey.export({ type: "spki", format: "der" }).toString("base64");
  return {
    publicKeyBase64,
    keyId: sha256(Buffer.from(publicKeyBase64, "base64")).slice(0, 8),
    sign: (canonical: string) => edSign(null, Buffer.from(canonical, "utf8"), privateKey).toString("base64"),
  };
}

const { agentSigningPublicKeyBase64, agentSigningKeyId, signAgentPayload, verifyAgentPayload } = await import("../server/agentSigning");
const { canonicalQueryPayload, canonicalizeQueryParams, computeQuerySigEd25519, computeQuerySignature } = await import("../server/liveQuery");
const { canonicalConfigJson, configDocumentHash, configUpdatedAtMs, canonicalAgentConfigPayload, signAgentConfig, verifyAgentConfigSignature } = await import("../server/agentConfig");
const { RUNTIME_JS } = await import("../server/agentInstaller");
const { canonicalAgentCommandV2, signAgentCommandV2, agentCommandExpiresAtMs } = await import("../server/agentCommandSigning");

const livequery = requireCjs("../agent/exsiem-livequery.js");
const actions = requireCjs("../agent/exsiem-actions.js");

const SERVER_KEY = agentSigningPublicKeyBase64();
const SERVER_KEY_ID = agentSigningKeyId();

// A section that throws (an export missing on one side, against an older tree)
// is ONE failed assertion, not a crashed run: the red proof needs a count.
async function guard(name: string, fn: () => unknown) {
  try { await fn(); } catch (e: any) { ok(false, `${name}: threw before finishing — ${e?.message ?? e}`); }
}

// ───────────────────────────── 0. the contract exists on both sides
section("0. the contract exists on both sides");
const serverReady = [computeQuerySigEd25519, signAgentConfig, canonicalConfigJson, canonicalAgentConfigPayload, configDocumentHash, configUpdatedAtMs, verifyAgentConfigSignature]
  .every((f) => typeof f === "function");
ok(serverReady, "server/liveQuery.ts exports computeQuerySigEd25519; server/agentConfig.ts exports signAgentConfig, canonicalConfigJson, canonicalAgentConfigPayload, configDocumentHash, configUpdatedAtMs, verifyAgentConfigSignature");
const agentReady = [livequery.verifyQueryEd25519, livequery.canonicalQueryPayload, livequery.canonicalizeQueryParams, actions.verifyConfigEd25519, actions.canonicalConfigJson, actions.canonicalConfigPayload, actions.configUpdatedAtMs]
  .every((f) => typeof f === "function");
ok(agentReady, "agent/exsiem-livequery.js exports verifyQueryEd25519, canonicalQueryPayload, canonicalizeQueryParams; agent/exsiem-actions.js exports verifyConfigEd25519, canonicalConfigJson, canonicalConfigPayload, configUpdatedAtMs");

// ───────────────────────────── 1. queries
section("1. live queries: signed by the server, verified by the agent bound to its own id");
await guard("1. live queries", () => {
  // Now, not a fixed date: the agent checks the signed expiry against its clock.
  const createdAt = new Date();
  const input = { agentId: "agent-1", queryType: "find_file", params: { namePattern: "*.conf", dir: "/etc" }, createdAt, ttlSecs: 300 };
  const sigEd25519 = computeQuerySigEd25519(input);
  const v2Input = { kind: "query" as const, id: "q-1", agentId: "agent-1", type: "find_file", params: { namePattern: "*.conf", dir: "/etc" }, createdAt, ttlSecs: 300 };
  // What GET /api/agents/queries/pending emits (res.json turns the Date into its ISO string):
  // v1 for agents installed before v2, and the v2 fields this agent requires
  // (tests/agent-command-signature-binds-id.test.ts covers v2 itself).
  const wire = { id: "q-1", queryType: "find_file", params: { namePattern: "*.conf", dir: "/etc" }, ttlSecs: 300, createdAt: createdAt.toISOString(), signature: computeQuerySignature(input), sigEd25519, ...signAgentCommandV2(v2Input) };
  ok(Buffer.from(sigEd25519, "base64").length === 64, "sigEd25519 is a 64-byte Ed25519 signature");
  ok(verifyAgentPayload(canonicalQueryPayload(input), sigEd25519), "…over the canonical query payload — the SAME string the HMAC covers");
  ok(livequery.canonicalQueryPayload(wire, "agent-1") === canonicalQueryPayload(input),
    "the agent builds the SAME canonical string the server signs");
  ok(livequery.canonicalizeQueryParams({ b: 2, a: 1 }) === canonicalizeQueryParams({ b: 2, a: 1 }) && livequery.canonicalizeQueryParams({ b: 2, a: 1 }) === '{"a":1,"b":2}',
    "…with the same params canonicalization (top-level keys sorted)");
  const good = livequery.verifyQueryEd25519(wire, "agent-1", SERVER_KEY);
  ok(good.ok === true && good.keyId === SERVER_KEY_ID, "the AGENT verifies the server's query signature with the public key, naming the key");
  const v1only = livequery.verifyQueryEd25519({ ...wire, sigEd25519V2: undefined }, "agent-1", SERVER_KEY);
  ok(!v1only.ok && /version-1/.test(v1only.reason), "…and requires the version-2 signature: the v1 one alone is refused");
  const tampered = livequery.verifyQueryEd25519({ ...wire, params: { namePattern: "*", dir: "/" } }, "agent-1", SERVER_KEY);
  ok(!tampered.ok && /does not verify/.test(tampered.reason), "a query whose params were altered is refused");
  ok(!livequery.verifyQueryEd25519({ ...wire, ttlSecs: 3600 }, "agent-1", SERVER_KEY).ok, "…so is one whose TTL was widened");
  ok(!livequery.verifyQueryEd25519({ ...wire, queryType: "file", params: { path: "/etc/shadow" } }, "agent-1", SERVER_KEY).ok, "…or whose type was changed");
  ok(!livequery.verifyQueryEd25519({ ...wire, createdAt: new Date(createdAt.getTime() + 1).toISOString() }, "agent-1", SERVER_KEY).ok, "…or whose createdAt was moved");
  ok(!livequery.verifyQueryEd25519(wire, "agent-2", SERVER_KEY).ok, "a query signed for ANOTHER agent is refused here (no cross-endpoint replay)");
  const other = otherKey();
  ok(!livequery.verifyQueryEd25519({ ...wire, sigEd25519: other.sign(canonicalQueryPayload(input)), sigEd25519V2: other.sign(canonicalAgentCommandV2(v2Input)) }, "agent-1", SERVER_KEY).ok, "a query signed by a different key is refused");
  const unsigned = livequery.verifyQueryEd25519({ ...wire, sigEd25519: undefined, sigEd25519V2: undefined }, "agent-1", SERVER_KEY);
  ok(!unsigned.ok && /carries no Ed25519 signature/.test(unsigned.reason) && new RegExp(SERVER_KEY_ID).test(unsigned.reason),
    "a query with no Ed25519 signature is refused, naming the pinned key");
  const noId = livequery.verifyQueryEd25519(wire, null, SERVER_KEY);
  ok(!noId.ok && /does not know its agent id/.test(noId.reason), "with the agent id not yet known the query is refused, saying why");
  const badKey = livequery.verifyQueryEd25519(wire, "agent-1", "garbage");
  ok(!badKey.ok && /not a valid Ed25519 public key/.test(badKey.reason), "an unusable pinned key refuses, naming the config problem");
  ok(!livequery.verifyQueryEd25519({ ...wire, sigEd25519V2: "!!" }, "agent-1", SERVER_KEY).ok, "a malformed signature is a refusal, never a throw");
  ok(!livequery.verifyQueryEd25519({ ...wire, createdAt: undefined }, "agent-1", SERVER_KEY).ok, "a query with no createdAt to bind to is refused");
  ok(!livequery.verifyQueryEd25519(null, "agent-1", SERVER_KEY).ok, "a non-object is refused");
});

// ───────────────────────────── 2. config
section("2. the config document: one canonical form, signed by the server, verified by the agent");
await guard("2. the config document", () => {
  // The documented form (docs/AGENT_IDENTITY_SERVICE.md): keys sorted at every
  // depth by code unit, no whitespace, arrays in order, undefined dropped, a
  // Date through toJSON, numbers as JSON.stringify makes them, NaN as null.
  const fixture = {
    zeta: [3, { y: 1, x: "é\"\\\n" }, null],
    alpha: { b: undefined, a: 1.0, "": true, Z: false },
    when: new Date("2026-09-21T00:00:00Z"),
    n: NaN, big: 1e21, nested: { fimPaths: ["/etc", "/bin"], rules: [{ id: "r2", on: true }, { id: "r1" }] },
  };
  const expected = '{"alpha":{"":true,"Z":false,"a":1},"big":1e+21,"n":null,"nested":{"fimPaths":["/etc","/bin"],"rules":[{"id":"r2","on":true},{"id":"r1"}]},"when":"2026-09-21T00:00:00.000Z","zeta":[3,{"x":"é\\"\\\\\\n","y":1},null]}';
  ok(canonicalConfigJson(fixture) === expected, "the server's canonical JSON is the documented form (sorted at every depth, no whitespace)");
  ok(actions.canonicalConfigJson(fixture) === expected, "…and the AGENT's canonical JSON is byte-identical to it");
  ok(canonicalConfigJson(JSON.parse(JSON.stringify(fixture))) === expected, "…and so is the canonical JSON of the document after a JSON round trip (what the wire carries)");
  ok(configDocumentHash(fixture) === sha256(expected), "configDocumentHash is sha256 over that text");
  ok(configUpdatedAtMs("2026-09-21T12:34:56.789Z") === 1789994096789 && configUpdatedAtMs(new Date(1789994096789)) === 1789994096789
     && configUpdatedAtMs(null) === null && configUpdatedAtMs("nope") === null && actions.configUpdatedAtMs("2026-09-21T12:34:56.789Z") === 1789994096789,
    "configUpdatedAt binds as integer milliseconds on both sides; none / unparseable is null");

  const config = { enableLiveQuery: true, queryPollSecs: 10, fimPaths: ["/etc"], nested: { b: 2, a: 1 } };
  const configUpdatedAt = new Date("2026-09-21T12:34:56.789Z");
  const input = { agentId: "agent-1", config, configUpdatedAt };
  const signed = signAgentConfig(input);
  ok(Buffer.from(signed.sigEd25519, "base64").length === 64 && signed.signingKeyId === SERVER_KEY_ID,
    "signAgentConfig yields a 64-byte signature and names the server's key");
  ok(canonicalAgentConfigPayload(input) === `agent-1|config|${sha256(canonicalConfigJson(config))}|${configUpdatedAt.getTime()}`,
    "the payload is agentId | config | sha256(canonical JSON) | configUpdatedAtMs");
  ok(verifyAgentConfigSignature(input, signed.sigEd25519), "the server's own verifier accepts it");
  // What GET /api/agents/config emits: the untouched body plus the two fields.
  const wire = JSON.parse(JSON.stringify({ config, configUpdatedAt: configUpdatedAt.toISOString(), ...signed }));
  ok(actions.canonicalConfigPayload(wire, "agent-1") === canonicalAgentConfigPayload(input),
    "the agent builds the SAME payload from the wire body with its own id");
  const good = actions.verifyConfigEd25519(wire, "agent-1", SERVER_KEY);
  ok(good.ok === true && good.keyId === SERVER_KEY_ID && good.signingKeyId === SERVER_KEY_ID, "the AGENT verifies the server's config signature with the public key");
  ok(actions.verifyConfigEd25519({ ...wire, configUpdatedAt: "2026-09-21T12:34:56.789+00:00" }, "agent-1", SERVER_KEY).ok,
    "the same instant spelled differently still verifies (the signature binds milliseconds, not the string)");
  ok(actions.verifyConfigEd25519({ ...wire, config: { nested: { a: 1, b: 2 }, fimPaths: ["/etc"], queryPollSecs: 10, enableLiveQuery: true } }, "agent-1", SERVER_KEY).ok,
    "…and the same document with keys in another order still verifies");

  const unsigned = actions.verifyConfigEd25519({ ...wire, sigEd25519: undefined, signingKeyId: undefined }, "agent-1", SERVER_KEY);
  ok(!unsigned.ok && unsigned.reason === "no-ed25519-signature", "a document with no Ed25519 signature is refused (no-ed25519-signature)");
  const other = otherKey();
  const foreign = actions.verifyConfigEd25519({ ...wire, sigEd25519: other.sign(canonicalAgentConfigPayload(input)), signingKeyId: other.keyId }, "agent-1", SERVER_KEY);
  ok(!foreign.ok && foreign.reason === "other-key" && foreign.signingKeyId === other.keyId, "a document signed by a different key is refused (other-key), naming it");
  ok(!actions.verifyConfigEd25519({ ...wire, sigEd25519: other.sign(canonicalAgentConfigPayload(input)), signingKeyId: SERVER_KEY_ID }, "agent-1", SERVER_KEY).ok,
    "…and a foreign signature claiming the server's key id is still refused — the id only picks the message");
  const tamperedValue = actions.verifyConfigEd25519({ ...wire, config: { ...config, nested: { b: 2, a: 99 } } }, "agent-1", SERVER_KEY);
  ok(!tamperedValue.ok && tamperedValue.reason === "invalid", "a document with a NESTED value altered is refused (invalid) — the hash covers every depth");
  ok(!actions.verifyConfigEd25519({ ...wire, config: { ...config, enableFim: false } }, "agent-1", SERVER_KEY).ok, "…so is one with a key added");
  ok(!actions.verifyConfigEd25519({ ...wire, config: { queryPollSecs: 10, fimPaths: ["/etc"], nested: { b: 2, a: 1 } } }, "agent-1", SERVER_KEY).ok, "…or a key removed");
  ok(!actions.verifyConfigEd25519(wire, "agent-2", SERVER_KEY).ok, "a document signed for ANOTHER agent is refused here");
  ok(!actions.verifyConfigEd25519({ ...wire, configUpdatedAt: new Date(configUpdatedAt.getTime() + 1).toISOString() }, "agent-1", SERVER_KEY).ok,
    "a document re-stamped with a different configUpdatedAt (1 ms) is refused");
  ok(!actions.verifyConfigEd25519({ ...wire, configUpdatedAt: null }, "agent-1", SERVER_KEY).ok, "…or with its configUpdatedAt removed");
  const noStamp = { agentId: "agent-1", config, configUpdatedAt: null };
  const noStampWire = { config, configUpdatedAt: null, ...signAgentConfig(noStamp) };
  ok(canonicalAgentConfigPayload(noStamp).endsWith("|none") && actions.verifyConfigEd25519(noStampWire, "agent-1", SERVER_KEY).ok,
    "a document the server has never stamped signs with 'none' and verifies");
  const noId = actions.verifyConfigEd25519(wire, null, SERVER_KEY);
  ok(!noId.ok && noId.reason === "no-agent-id", "with the agent id not yet known the document is refused (no-agent-id)");
  const badKey = actions.verifyConfigEd25519(wire, "agent-1", "garbage");
  ok(!badKey.ok && badKey.reason === "pinned-key-invalid", "an unusable pinned key refuses everything (pinned-key-invalid)");
  ok(!actions.verifyConfigEd25519({ ...wire, sigEd25519: "!!" }, "agent-1", SERVER_KEY).ok && !actions.verifyConfigEd25519(null, "agent-1", SERVER_KEY).ok,
    "a malformed signature or a non-object is a refusal, never a throw");
});

// ───────────────────────────── 3–5. a real agent
section("3–5. a real agent process against a mock server");

interface Mock {
  offeredKey: string | null;                       // what register/heartbeat offer as signingKey
  configDoc: (pull: number) => Record<string, unknown>; // the /api/agents/config body, by pull number (1-based)
  pendingQueries: any[];                           // handed once, on the first query poll
  queryResults: Map<string, { status: string; result: any; rowCount?: number }>;
  logBodies: string[];
  configPulls: number;
  queryPolls: number;
}
function startMock(state: Mock) {
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const url = (req.url ?? "").split("?")[0];
    let body = "";
    req.on("data", (c) => { body += c; });
    req.on("end", () => {
      const json = (o: any, code = 200) => { res.writeHead(code, { "Content-Type": "application/json" }); res.end(JSON.stringify(o)); };
      const identity = () => ({ agentId: "mock-agent-1", ...(state.offeredKey ? { signingKey: { publicKey: state.offeredKey, keyId: sha256(Buffer.from(state.offeredKey, "base64")).slice(0, 8), algorithm: "ed25519" } } : {}) });
      if (url === "/api/agents/register") return json({ message: "Registered", ...identity() });
      if (url === "/api/agents/heartbeat") return json({ message: "ok", ...identity() });
      if (url === "/api/agents/config") { state.configPulls++; return json(state.configDoc(state.configPulls)); }
      if (url === "/api/agents/logs") { state.logBodies.push(body); return json({ ok: true }); }
      if (url === "/api/agents/queries/pending") {
        state.queryPolls++;
        const out = state.pendingQueries; state.pendingQueries = [];
        return json({ queries: out });
      }
      if (url.startsWith("/api/agents/queries/") && url.endsWith("/result")) {
        const id = decodeURIComponent(url.split("/")[4]);
        try { const p = JSON.parse(body || "{}"); state.queryResults.set(id, { status: p.status, result: p.result, rowCount: p.rowCount }); } catch {}
        return json({ message: "recorded" });
      }
      if (url === "/api/agents/actions/pending") return json({ actions: [] });
      return json({});
    });
  });
  return new Promise<{ port: number; close: () => Promise<void> }>((resolve) => {
    server.listen(0, "127.0.0.1", () => resolve({ port: (server.address() as any).port, close: () => new Promise<void>((r) => server.close(() => r())) }));
  });
}
function installedAgentDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "exsiem-signed-qc-"));
  for (const name of RUNTIME_JS) copyFileSync(join(AGENT_SRC, name), join(dir, name));
  return dir;
}
// Runs the agent until `until()` holds (checked every 500ms) or the deadline.
async function runAgent(env: Record<string, string>, mockPort: number, dir: string, until: () => boolean, deadlineMs: number) {
  const child: ChildProcess = spawn(process.execPath, ["exsiem-agent.js"], {
    cwd: dir,
    env: {
      ...process.env,
      EXSIEM_URL: `http://127.0.0.1:${mockPort}`, EXSIEM_API_KEY: "exs_testonlykey_notasecret", EXSIEM_AGENT_NAME: "signed-qc-probe",
      EXSIEM_SERVICE_MANAGED: "1",
      ENABLE_FIM: "false", ENABLE_SCA: "false", ENABLE_INVENTORY: "false", ENABLE_ROOTCHECK: "false", ENABLE_NETWORK_MONITOR: "false",
      ENABLE_ACTIVE_RESPONSE: "false", ENABLE_REMOTE_UPGRADE: "false",
      // Live query is NOT enabled locally: in every scenario it is the pushed
      // config document that arms it, so whether queries get polled at all is
      // the proof of whether that document was applied.
      ...env,
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let out = "";
  child.stdout?.on("data", (d) => { out += d.toString(); });
  child.stderr?.on("data", (d) => { out += d.toString(); });
  await new Promise<void>((resolve) => {
    const started = Date.now();
    const tick = setInterval(() => {
      if (until() || Date.now() - started > deadlineMs) { clearInterval(tick); resolve(); }
    }, 500);
    child.on("exit", () => { clearInterval(tick); resolve(); });
  });
  // Give an in-flight result report / log flush a moment, then stop the agent.
  await new Promise((r) => setTimeout(r, 6_000));
  try { child.kill("SIGKILL"); } catch {}
  return out;
}
const AGENT_ID = "mock-agent-1";
// A query as GET /api/agents/queries/pending would deliver it, signed for `forAgent` by `signer`.
const wireQuery = (id: string, queryType: string, params: Record<string, unknown>, signer: ((c: string) => string) | null, forAgent = AGENT_ID) => {
  const createdAt = new Date().toISOString();
  const input = { agentId: forAgent, queryType, params, createdAt, ttlSecs: 300 };
  // v1 and v2, both made by `signer`, as the real route sends them.
  const v2 = { kind: "query" as const, id, agentId: forAgent, type: queryType, params, createdAt, ttlSecs: 300 };
  return {
    id, queryType, params, ttlSecs: 300, createdAt, signature: "x".repeat(64),
    ...(signer ? { sigEd25519: signer(canonicalQueryPayload(input)), expiresAt: new Date(agentCommandExpiresAtMs(createdAt, 300)).toISOString(), sigEd25519V2: signer(canonicalAgentCommandV2(v2)) } : {}),
  };
};
const LIVE_QUERY_ON = { enableLiveQuery: true, queryPollSecs: 10 };
const STAMP_A = "2026-09-21T00:00:00.000Z", STAMP_B = "2026-09-21T01:00:00.000Z";
const readJson = (p: string) => { try { return JSON.parse(readFileSync(p, "utf8")); } catch { return null; } };
const tamperEvents = (bodies: string[], event: string) => bodies.reduce((n, b) => n + (b.match(new RegExp(`"event":"${event}"`, "g")) || []).length, 0);

// The mock signs its config document with the server module; without that
// there is nothing to hand a real agent, so the three scenarios are three
// failures, not a crash.
if (!serverReady) {
  for (const n of ["3. key offered on first contact", "4. key pinned, unsigned config", "5. no key anywhere"]) ok(false, `${n}: not run — the server modules cannot sign a config document`);
}

// (3) key offered on first contact; a signed config; five queries
if (serverReady) await guard("3. key offered on first contact", async () => {
  const attacker = otherKey();
  const state: Mock = {
    offeredKey: SERVER_KEY, configPulls: 0, queryPolls: 0, logBodies: [], queryResults: new Map(),
    configDoc: () => ({ config: LIVE_QUERY_ON, configUpdatedAt: STAMP_A, ...signAgentConfig({ agentId: AGENT_ID, config: LIVE_QUERY_ON, configUpdatedAt: STAMP_A }) }),
    pendingQueries: [
      wireQuery("q-good", "processes", {}, signAgentPayload),
      wireQuery("q-unsigned", "processes", {}, null),
      wireQuery("q-foreign", "processes", {}, attacker.sign),
      wireQuery("q-other-agent", "processes", {}, signAgentPayload, "mock-agent-2"),
      // Signed for /etc/hostname, delivered asking for another file.
      { ...wireQuery("q-tampered", "file", { path: "/etc/hostname" }, signAgentPayload), params: { path: "/etc/passwd" } },
    ],
  };
  const mock = await startMock(state);
  const dir = installedAgentDir();
  try {
    const out = await runAgent({}, mock.port, dir, () => state.queryResults.size >= 5, 60_000);
    section("3. key offered on first contact: the signed config applies, the signed query runs, the rest are refused");
    ok(readJson(join(dir, "agent-config.json"))?.serverSigningKey === SERVER_KEY, "the agent pinned the offered key on first contact (register answers before the first config pull)");
    ok(/Applied centrally-pushed config: enableLiveQuery, queryPollSecs/.test(out), "the SIGNED config document was applied");
    const runtime = readJson(join(dir, "agent-runtime-config.json"));
    ok(runtime?.configUpdatedAt === STAMP_A && runtime?.config?.enableLiveQuery === true, "…and persisted as the last known-good push");
    ok(state.queryPolls > 0, `…which is what armed the live-query poll at all (${state.queryPolls} polls)`);
    ok(state.queryResults.size === 5, `every one of the five queries got a result (${state.queryResults.size}/5)`);
    const good = state.queryResults.get("q-good");
    ok(good?.status === "completed" && Array.isArray(good.result) && typeof good.rowCount === "number",
      `the server-signed query RAN and reported rows (${good?.status}, ${good?.rowCount} rows)`);
    const refused = (id: string) => { const r = state.queryResults.get(id); return { r, msg: String(r?.result?.error ?? "") }; };
    const unsigned = refused("q-unsigned");
    ok(unsigned.r?.status === "failed" && /^refused: .*carries no Ed25519 signature/.test(unsigned.msg) && new RegExp(SERVER_KEY_ID).test(unsigned.msg),
      `an unsigned query is refused with a failed result the server records, naming the pinned key (${unsigned.msg})`);
    const foreign = refused("q-foreign");
    ok(foreign.r?.status === "failed" && /^refused: .*does not verify/.test(foreign.msg), `a query signed by another key is refused (${foreign.msg})`);
    const otherAgent = refused("q-other-agent");
    ok(otherAgent.r?.status === "failed" && /^refused: .*does not verify/.test(otherAgent.msg), "a query the server signed for ANOTHER agent is refused here");
    const tampered = refused("q-tampered");
    ok(tampered.r?.status === "failed" && /^refused: .*does not verify/.test(tampered.msg) && tampered.r?.result?.error !== undefined && !Array.isArray(tampered.r?.result),
      "a query whose params were altered after signing is refused before it runs — no rows, only the refusal");
    ok(state.logBodies.some((b) => /"queryId":"q-unsigned"/.test(b) && /"status":"failed"/.test(b)), "…and the refusal is in the live-query audit trail as a failed query");
    ok(tamperEvents(state.logBodies, "config-signature") === 0, "no config-signature tamper event: the document verified");
    ok(!/no server signing key is pinned yet/.test(out), "nothing said the key was not pinned — it was, before the first pull");
    ok(/Signing\s*:\s*no server key pinned yet/.test(out), "(the banner ran before registration, so it still said 'not pinned yet')");
  } finally { await mock.close(); rmSync(dir, { recursive: true, force: true }); }
});

// (4) key pinned; an UNSIGNED config, served three times; then a foreign-signed one
if (serverReady) await guard("4. key pinned, unsigned config", async () => {
  const other = otherKey();
  const state: Mock = {
    offeredKey: SERVER_KEY, configPulls: 0, queryPolls: 0, logBodies: [], queryResults: new Map(),
    // Pulls 1–3: the same unsigned document (boot + two heartbeats). Pull 4+: a
    // different document, signed by a key this agent does not pin.
    configDoc: (pull) => pull <= 3
      ? { config: LIVE_QUERY_ON, configUpdatedAt: STAMP_A }
      : { config: LIVE_QUERY_ON, configUpdatedAt: STAMP_B, sigEd25519: other.sign(canonicalAgentConfigPayload({ agentId: AGENT_ID, config: LIVE_QUERY_ON, configUpdatedAt: STAMP_B })), signingKeyId: other.keyId },
    pendingQueries: [wireQuery("q-never-polled", "processes", {}, signAgentPayload)],
  };
  const mock = await startMock(state);
  const dir = installedAgentDir();
  writeFileSync(join(dir, "agent-config.json"), JSON.stringify({ serverSigningKey: SERVER_KEY }));
  try {
    // Boot pull, then heartbeats at ~60 s and ~120 s (doc A ×3), then ~180 s (doc B).
    const out = await runAgent({}, mock.port, dir, () => state.configPulls >= 4 && tamperEvents(state.logBodies, "config-signature") >= 2, 215_000);
    section("4. key pinned: an unsigned config is not applied, and the refusal is reported once per document");
    ok(state.configPulls >= 4, `the mock served the document on ${state.configPulls} pulls (boot + heartbeats)`);
    ok(!/Applied centrally-pushed config/.test(out), "the UNSIGNED document was never applied");
    ok(!existsSync(join(dir, "agent-runtime-config.json")), "…nothing was persisted as a known-good push");
    ok(state.queryPolls === 0, `…and live query was never armed by it (${state.queryPolls} query polls)`);
    const refusedA = (out.match(new RegExp(`Refused the config document \\(configUpdatedAt ${STAMP_A}\\)`, "g")) || []).length;
    ok(refusedA === 1, `the refusal of the unsigned document was logged exactly once across ${Math.min(state.configPulls, 3)} pulls of it (${refusedA})`);
    ok(/carries no Ed25519 signature/.test(out) && new RegExp(`pins the server's signing key \\(${SERVER_KEY_ID}\\)`).test(out) && /Nothing in it was applied/.test(out),
      "…saying what was wrong, which key the agent pins, and that the last applied configuration stays in force");
    const events = state.logBodies.flatMap((b) => { try { const p = JSON.parse(b); const list = Array.isArray(p) ? p : Array.isArray(p.logs) ? p.logs : Array.isArray(p.events) ? p.events : [p]; return list; } catch { return []; } })
      .filter((e: any) => e?.metadata?.event === "config-signature");
    const eventsA = events.filter((e: any) => e.metadata.configUpdatedAt === STAMP_A);
    ok(eventsA.length === 1 && eventsA[0].source === "agent-tamper" && eventsA[0].category === "agent-tamper" && eventsA[0].level === "warning",
      `…and reported to the SIEM as ONE agent-tamper event for that document (${eventsA.length})`);
    ok(eventsA[0]?.metadata?.reason === "no-ed25519-signature" && eventsA[0]?.metadata?.pinnedKeyId === SERVER_KEY_ID && eventsA[0]?.metadata?.signingKeyId === null,
      "…whose metadata carries the reason code, the pinned key id and the (absent) signing key id");
    const eventsB = events.filter((e: any) => e.metadata.configUpdatedAt === STAMP_B);
    ok(eventsB.length === 1 && eventsB[0].metadata.reason === "other-key" && eventsB[0].metadata.signingKeyId === other.keyId,
      `a DIFFERENT document, signed by another key, is reported once more — once per document, not once ever (${eventsB.length}, ${eventsB[0]?.metadata?.reason})`);
    ok(new RegExp(`signed by key ${other.keyId}, but this agent pins ${SERVER_KEY_ID}`).test(out) && /rotated/.test(out),
      "…naming both keys and what to do if the server's key was legitimately rotated");
    ok(tamperEvents(state.logBodies, "config-signature") === 2, `two config-signature events in total across ${state.configPulls} pulls`);
    ok(!/no server signing key is pinned yet/.test(out) && new RegExp(`Signing\\s*:\\s*server key pinned \\(${SERVER_KEY_ID}\\)`).test(out),
      "the banner named the pinned key and nothing said it was missing");
  } finally { await mock.close(); rmSync(dir, { recursive: true, force: true }); }
});

// (5) no key anywhere — today's behaviour, said once each
if (serverReady) await guard("5. no key anywhere", async () => {
  const state: Mock = {
    offeredKey: null, configPulls: 0, queryPolls: 0, logBodies: [], queryResults: new Map(),
    configDoc: () => ({ config: LIVE_QUERY_ON, configUpdatedAt: STAMP_A }),
    pendingQueries: [wireQuery("q-legacy", "processes", {}, null)],
  };
  const mock = await startMock(state);
  const dir = installedAgentDir();
  try {
    const out = await runAgent({}, mock.port, dir, () => state.queryResults.size >= 1, 60_000);
    section("5. no key anywhere: today's behaviour, and the agent says so once per channel");
    ok(readJson(join(dir, "agent-config.json")) === null || readJson(join(dir, "agent-config.json")).serverSigningKey === undefined, "with nothing offered, nothing is pinned");
    ok(/Applied centrally-pushed config: enableLiveQuery, queryPollSecs/.test(out), "the unsigned config document is applied as before");
    ok((out.match(/\[config\] no server signing key is pinned yet/g) || []).length === 1, "…and the agent says exactly once that the document was accepted on the channel alone");
    const legacy = state.queryResults.get("q-legacy");
    ok(legacy?.status === "completed" && Array.isArray(legacy.result), `the unsigned query runs as before (${legacy?.status})`);
    ok((out.match(/\[live-query\] no server signing key is pinned yet/g) || []).length === 1, "…and the agent says exactly once that queries are accepted on the channel alone");
    ok(tamperEvents(state.logBodies, "config-signature") === 0, "no tamper event: there is no pin to violate");
  } finally { await mock.close(); rmSync(dir, { recursive: true, force: true }); }
});

console.log(`\n═══════════════════════════════════════════════════`);
console.log(`  Agent signed queries + config: ${passed} passed, ${failed} failed`);
console.log(`═══════════════════════════════════════════════════`);
if (failed > 0) { failures.forEach((f) => console.log(`  ❌ ${f}`)); process.exit(1); }
console.log("\n✅ All agent signed-queries/config tests passed!");
process.exit(0);
