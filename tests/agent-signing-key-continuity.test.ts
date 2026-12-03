/**
 * Agent signing key continuity — rotating the server's Ed25519 key without
 * touching every endpoint.
 *
 * Before this, the signing key followed the master secret (FIELD_ENCRYPTION_KEY
 * else SESSION_SECRET) and a pinned agent refused any other key, so rotating
 * the server's key meant editing agent-config.json on every endpoint or
 * reinstalling. Now:
 *   • AGENT_SIGNING_SEED derives the key on its own, so it rotates independently
 *     of the master secret (and the master secret no longer moves it);
 *   • AGENT_SIGNING_PREVIOUS_SEED opens a rotation window: the descriptor
 *     gains `continuity` — the previous key's id and the PREVIOUS private key's
 *     signature over a canonical string binding the new key;
 *   • agent/exsiem-keypin.js evaluateOfferedKey rotates a pin only when that
 *     signature verifies under the key the agent already trusts, and refuses
 *     everything else exactly as before.
 *
 * What this gate proves:
 *   1. the server: the descriptor with and without a window; the seed changes
 *      the key and the master secret then does not; the continuity signature
 *      verifies under the previous key and NOT under the new one; the string
 *      is the agent module's spelling; nothing private leaves
 *   2. evaluateOfferedKey's full matrix: pin / keep / rotate / every refusal
 *   3. a REAL agent process: pins key A, is offered key B with continuity and
 *      rotates (persisted, reported as signing-key-rotated), is offered key C
 *      without continuity and refuses (signing-key-mismatch, pin unchanged)
 *
 * Section 3 is written against the adoptServerIdentity change that calls
 * evaluateOfferedKey; until that lands in agent/exsiem-agent.js the "rotate"
 * assertions are red and say so by name.
 *
 * Run: npx tsx tests/agent-signing-key-continuity.test.ts
 */

process.env.FIELD_ENCRYPTION_KEY ||= "continuity-master-key-0123456789abcdef0123456789abcdef";
process.env.SESSION_SECRET ||= "continuity-session-secret-0123456789abcdef";
process.env.DATABASE_URL ||= "postgresql://unused:unused@127.0.0.1:1/unused";
process.env.EXSIEM_OFFLINE ||= "true";
// The gate drives both settings itself; an operator's shell must not leak in.
delete process.env.AGENT_SIGNING_SEED;
delete process.env.AGENT_SIGNING_PREVIOUS_SEED;

import { createServer, type IncomingMessage, type ServerResponse } from "http";
import { spawn, type ChildProcess } from "child_process";
import { createRequire } from "module";
import { createHash, generateKeyPairSync, sign as edSign } from "crypto";
import { copyFileSync, mkdtempSync, readFileSync, rmSync } from "fs";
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
const keyIdOf = (publicKeyBase64: string) => sha256(Buffer.from(publicKeyBase64, "base64")).slice(0, 8);

// A key that is nobody's: an impersonator, or a server the agent never met.
function strangerKey() {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const publicKeyBase64 = publicKey.export({ type: "spki", format: "der" }).toString("base64");
  return { publicKeyBase64, keyId: keyIdOf(publicKeyBase64), sign: (c: string) => edSign(null, Buffer.from(c, "utf8"), privateKey).toString("base64") };
}

const signing = await import("../server/agentSigning");
const { agentSigningPublicKeyBase64, agentSigningKeyDescriptor, agentSigningContinuity, signAgentPayload, verifyAgentPayload, continuityCanonical } = signing;
const { RUNTIME_JS } = await import("../server/agentInstaller");
const { canonicalActionPayload } = await import("../server/activeResponse");
const { canonicalAgentCommandV2, agentCommandExpiresAtMs } = await import("../server/agentCommandSigning");
const keypin = requireCjs("../agent/exsiem-keypin.js");

/** Run `fn` with the two settings set (or unset with undefined), restoring after. */
function withSeeds<T>(seed: string | undefined, previous: string | undefined, fn: () => T): T {
  const before = { seed: process.env.AGENT_SIGNING_SEED, previous: process.env.AGENT_SIGNING_PREVIOUS_SEED };
  if (seed === undefined) delete process.env.AGENT_SIGNING_SEED; else process.env.AGENT_SIGNING_SEED = seed;
  if (previous === undefined) delete process.env.AGENT_SIGNING_PREVIOUS_SEED; else process.env.AGENT_SIGNING_PREVIOUS_SEED = previous;
  try { return fn(); } finally {
    if (before.seed === undefined) delete process.env.AGENT_SIGNING_SEED; else process.env.AGENT_SIGNING_SEED = before.seed;
    if (before.previous === undefined) delete process.env.AGENT_SIGNING_PREVIOUS_SEED; else process.env.AGENT_SIGNING_PREVIOUS_SEED = before.previous;
  }
}
const SEED_A = "rotation-seed-A-0123456789abcdef0123456789abcdef";
const SEED_B = "rotation-seed-B-fedcba9876543210fedcba9876543210";
const SEED_C = "rotation-seed-C-00112233445566778899aabbccddeeff";

// ───────────────────────────── 1. the server
section("1. the server: descriptor with and without a rotation window");
const MASTER_KEY = agentSigningPublicKeyBase64();
const KEY_A = withSeeds(SEED_A, undefined, () => agentSigningPublicKeyBase64());
const KEY_B = withSeeds(SEED_B, undefined, () => agentSigningPublicKeyBase64());
const KEY_C = withSeeds(SEED_C, undefined, () => agentSigningPublicKeyBase64());
const ID_A = keyIdOf(KEY_A), ID_B = keyIdOf(KEY_B), ID_C = keyIdOf(KEY_C);
{
  const plain = agentSigningKeyDescriptor();
  ok(JSON.stringify(Object.keys(plain).sort()) === JSON.stringify(["algorithm", "keyId", "publicKey"]),
    "outside a rotation window the descriptor is exactly {publicKey, keyId, algorithm} — no `continuity` key, not even undefined");
  ok(agentSigningContinuity() === null, "…and agentSigningContinuity() is null");
  ok(!("continuity" in JSON.parse(JSON.stringify(plain))), "…so the JSON an agent receives is byte-for-byte what it was (older agents unaffected)");

  // AGENT_SIGNING_SEED decouples the key from the master secret.
  ok(KEY_A !== MASTER_KEY && keyIdOf(KEY_A) !== keyIdOf(MASTER_KEY), "AGENT_SIGNING_SEED derives a different key than the master secret does");
  ok(KEY_A !== KEY_B && KEY_B !== KEY_C && KEY_A !== KEY_C, "different seeds derive different keys");
  ok(withSeeds(SEED_A, undefined, () => agentSigningPublicKeyBase64()) === KEY_A, "…deterministically (the same seed derives the same key again — a cluster sharing the seed shares the key)");
  const master = process.env.FIELD_ENCRYPTION_KEY!;
  const underOtherMaster = withSeeds(SEED_A, undefined, () => {
    process.env.FIELD_ENCRYPTION_KEY = "a-rotated-master-key-fedcba9876543210fedcba9876543210";
    try { return agentSigningPublicKeyBase64(); } finally { process.env.FIELD_ENCRYPTION_KEY = master; }
  });
  ok(underOtherMaster === KEY_A, "with AGENT_SIGNING_SEED set, rotating the master secret does NOT change the signing key (the two are decoupled)");
  process.env.FIELD_ENCRYPTION_KEY = "a-rotated-master-key-fedcba9876543210fedcba9876543210";
  ok(agentSigningPublicKeyBase64() !== MASTER_KEY, "without the seed, the key still follows the master secret (today's behaviour is intact)");
  process.env.FIELD_ENCRYPTION_KEY = master;
  ok(agentSigningPublicKeyBase64() === MASTER_KEY, "…and restoring it restores the key");
  ok(withSeeds("   ", undefined, () => agentSigningPublicKeyBase64()) === MASTER_KEY, "a whitespace-only AGENT_SIGNING_SEED is unset, not a seed of spaces");

  // A rotation window: B is current, A is previous.
  const logged: string[] = [];
  const origLog = console.log;
  console.log = (...a: unknown[]) => { logged.push(a.map(String).join(" ")); };
  let window: ReturnType<typeof agentSigningKeyDescriptor>;
  let windowAgain: ReturnType<typeof agentSigningKeyDescriptor>;
  let sigUnderB = "";
  try {
    window = withSeeds(SEED_B, SEED_A, () => agentSigningKeyDescriptor());
    windowAgain = withSeeds(SEED_B, SEED_A, () => { const d = agentSigningKeyDescriptor(); sigUnderB = signAgentPayload("payload"); return d; });
  } finally { console.log = origLog; }
  ok(window.publicKey === KEY_B && window.keyId === ID_B && window.algorithm === "ed25519", "in a window the descriptor carries the NEW key (B)");
  ok(JSON.stringify(Object.keys(window).sort()) === JSON.stringify(["algorithm", "continuity", "keyId", "publicKey"]),
    "…plus exactly one more field, `continuity`");
  ok(!!window.continuity && JSON.stringify(Object.keys(window.continuity).sort()) === JSON.stringify(["previousKeyId", "signature"]),
    "continuity is exactly {previousKeyId, signature}");
  ok(window.continuity?.previousKeyId === ID_A, `continuity.previousKeyId names the previous key (${ID_A})`);
  const canonicalB = continuityCanonical(ID_B, KEY_B);
  ok(Buffer.from(window.continuity!.signature, "base64").length === 64, "the continuity signature is a 64-byte Ed25519 signature");
  ok(verifyAgentPayload(canonicalB, window.continuity!.signature, KEY_A), "…that verifies under the PREVIOUS key (A) over the continuity string for B");
  ok(!verifyAgentPayload(canonicalB, window.continuity!.signature, KEY_B), "…and does NOT verify under the new key (B) — B cannot vouch for itself");
  ok(!verifyAgentPayload(continuityCanonical(ID_A, KEY_A), window.continuity!.signature, KEY_A), "…nor over the continuity string for any other key");
  ok(!verifyAgentPayload(canonicalB, window.continuity!.signature, MASTER_KEY), "…nor under the master-derived key that was never part of this window");
  ok(verifyAgentPayload("payload", sigUnderB, KEY_B) && !verifyAgentPayload("payload", sigUnderB, KEY_A),
    "signAgentPayload signs with the NEW key during the window — manifests and actions are B's from the moment the window opens");
  ok(canonicalB === keypin.continuityCanonical(ID_B, KEY_B) && canonicalB === `${keypin.CONTINUITY_CANONICAL_PREFIX}|${ID_B}|${KEY_B}`,
    "the continuity string is agent/exsiem-keypin.js's one spelling: exsiem-agent-signing-continuity-v1|<keyId>|<publicKey>");
  ok(keypin.CONTINUITY_CANONICAL_PREFIX === "exsiem-agent-signing-continuity-v1", "…with the v1 prefix");
  ok(JSON.stringify(window) === JSON.stringify(windowAgain), "the window descriptor is stable across calls (cached, not re-signed differently)");
  ok(logged.filter((l) => /rotation window: previous key/.test(l) && new RegExp(`${ID_A} vouches for ${ID_B}`).test(l)).length === 1,
    "the server logs ONCE that it is in a rotation window, naming both key ids and when to close it");
  const json = JSON.stringify(window);
  ok(!/private|302e0201|PRIVATE KEY/i.test(json) && !/302e020100300506032b657004220420/.test(Buffer.from(json).toString("hex")),
    "nothing private is in the descriptor (no PKCS8 material, no seed)");
  ok(!Object.keys(signing).some((k) => /private|seed/i.test(k)), "…and the module exports nothing that hands out a private key or a seed");
  ok(window.continuity !== agentSigningContinuity() && withSeeds(SEED_B, SEED_A, () => { const d = agentSigningKeyDescriptor(); d.continuity!.signature = "x"; return agentSigningKeyDescriptor().continuity!.signature !== "x"; }),
    "each descriptor is a fresh object — a caller mutating one does not poison the next");

  // The master → dedicated-seed migration: the previous key was derived from
  // the master secret, so the previous "seed" IS the master secret.
  const migrate = withSeeds(SEED_A, process.env.FIELD_ENCRYPTION_KEY, () => agentSigningKeyDescriptor());
  ok(migrate.publicKey === KEY_A && migrate.continuity?.previousKeyId === keyIdOf(MASTER_KEY)
    && verifyAgentPayload(continuityCanonical(ID_A, KEY_A), migrate.continuity!.signature, MASTER_KEY),
    "moving from the master-derived key to a dedicated seed: AGENT_SIGNING_PREVIOUS_SEED=<master secret> makes the master-derived key vouch for the new one");

  // Closing the window.
  const closed = withSeeds(SEED_B, undefined, () => agentSigningKeyDescriptor());
  ok(closed.publicKey === KEY_B && !("continuity" in closed), "removing AGENT_SIGNING_PREVIOUS_SEED closes the window: key B, no continuity");

  // A previous seed that derives the current key vouches for nothing.
  const warned: string[] = [];
  const origWarn = console.warn;
  console.warn = (...a: unknown[]) => { warned.push(a.map(String).join(" ")); };
  let same: ReturnType<typeof agentSigningKeyDescriptor>;
  try { same = withSeeds(SEED_B, SEED_B, () => agentSigningKeyDescriptor()); } finally { console.warn = origWarn; }
  ok(same.publicKey === KEY_B && !("continuity" in same), "a previous seed equal to the current one advertises no continuity (there is no rotation to vouch for)");
  ok(warned.some((w) => /derives the same key/.test(w)), "…and warns the operator");
  ok(withSeeds(SEED_B, "  ", () => !("continuity" in agentSigningKeyDescriptor())), "a whitespace-only previous seed is unset");
}

// ───────────────────────────── 2. evaluateOfferedKey
section("2. evaluateOfferedKey: pin / keep / rotate / refuse");
const DESC_A = withSeeds(SEED_A, undefined, () => agentSigningKeyDescriptor());
const DESC_B_FROM_A = withSeeds(SEED_B, SEED_A, () => agentSigningKeyDescriptor());
const DESC_C = withSeeds(SEED_C, undefined, () => agentSigningKeyDescriptor());
{
  const ev = keypin.evaluateOfferedKey as (i: unknown) => { action: string; reason: string; offeredKeyId: string | null; pinnedKeyId: string | null };
  const is = (r: { action: string; reason: string }, action: string, reason: string) => r.action === action && r.reason === reason;

  const pin = ev({ pinned: null, offered: DESC_A });
  ok(is(pin, "pin", "no-pin") && pin.offeredKeyId === ID_A && pin.pinnedKeyId === null, "no pin + a valid key → pin (trust on first use), naming the offered id");
  ok(is(ev({ pinned: "", offered: DESC_A }), "pin", "no-pin") && is(ev({ pinned: undefined, offered: DESC_A }), "pin", "no-pin"), "…an empty or absent pin counts as no pin");
  const keep = ev({ pinned: KEY_A, offered: DESC_A });
  ok(is(keep, "keep", "same-key") && keep.offeredKeyId === ID_A && keep.pinnedKeyId === ID_A, "the pinned key offered again → keep");
  ok(is(ev({ pinned: KEY_B, offered: DESC_B_FROM_A }), "keep", "same-key"), "…even when it arrives with a continuity block (an agent that already rotated keeps B)");

  const rot = ev({ pinned: KEY_A, offered: DESC_B_FROM_A });
  ok(is(rot, "rotate", "continuity-verified") && rot.offeredKeyId === ID_B && rot.pinnedKeyId === ID_A,
    "pinned A, offered B with continuity from A whose signature verifies under A → rotate");
  ok(is(ev({ pinned: KEY_A, offered: { ...DESC_B_FROM_A, keyId: "deadbeef" } }), "rotate", "continuity-verified"),
    "…the descriptor's own keyId claim is ignored — the agent computes the id from the key bytes it was given");

  ok(is(ev({ pinned: KEY_A, offered: DESC_C }), "refuse", "no-continuity"), "pinned A, offered C with NO continuity → refuse (no-continuity) — today's mismatch");
  ok(is(ev({ pinned: KEY_A, offered: { ...DESC_B_FROM_A, continuity: undefined } }), "refuse", "no-continuity"), "…continuity stripped in flight → refuse");
  ok(is(ev({ pinned: KEY_C, offered: DESC_B_FROM_A }), "refuse", "continuity-for-another-key"),
    "pinned C, offered B whose continuity names A → refuse (continuity-for-another-key): an agent that missed a window does not chain through it");
  ok(is(ev({ pinned: MASTER_KEY, offered: DESC_B_FROM_A }), "refuse", "continuity-for-another-key"), "…the same for an agent still on the master-derived key");
  const stranger = strangerKey();
  ok(is(ev({ pinned: KEY_A, offered: { ...DESC_B_FROM_A, continuity: { previousKeyId: ID_A, signature: stranger.sign(continuityCanonical(ID_B, KEY_B)) } } }), "refuse", "continuity-signature-invalid"),
    "continuity naming A but signed by a THIRD key → refuse (continuity-signature-invalid): naming the pinned key is not the same as holding it");
  ok(is(ev({ pinned: KEY_A, offered: { ...DESC_B_FROM_A, continuity: { previousKeyId: ID_A, signature: withSeeds(SEED_B, undefined, () => signAgentPayload(continuityCanonical(ID_B, KEY_B))) } } }), "refuse", "continuity-signature-invalid"),
    "…signed by the NEW key itself → refuse (B cannot vouch for B)");
  ok(is(ev({ pinned: KEY_A, offered: { ...DESC_C, continuity: DESC_B_FROM_A.continuity } }), "refuse", "continuity-signature-invalid"),
    "…A's genuine signature for B pasted onto key C → refuse (the string binds the key bytes)");
  ok(is(ev({ pinned: KEY_A, offered: { ...DESC_B_FROM_A, publicKey: KEY_C } }), "refuse", "continuity-signature-invalid"),
    "…the key swapped under a genuine continuity block → refuse");
  for (const [what, continuity] of [
    ["a string", "abc"], ["a number", 7], ["an empty object", {}], ["a missing signature", { previousKeyId: ID_A }],
    ["an empty signature", { previousKeyId: ID_A, signature: "" }], ["a numeric previousKeyId", { previousKeyId: 1, signature: DESC_B_FROM_A.continuity!.signature }],
    ["a signature that is not base64", { previousKeyId: ID_A, signature: "!!not base64!!" }],
  ] as const) {
    const r = ev({ pinned: KEY_A, offered: { ...DESC_B_FROM_A, continuity } });
    ok(r.action === "refuse" && /^continuity-(malformed|signature-invalid)$/.test(r.reason), `malformed continuity (${what}) → refuse (${r.reason})`);
  }
  ok(is(ev({ pinned: KEY_A, offered: { ...DESC_B_FROM_A, continuity: { previousKeyId: ID_A, signature: Buffer.alloc(63).toString("base64") } } }), "refuse", "continuity-signature-invalid"),
    "a 63-byte signature → refuse");
  ok(is(ev({ pinned: KEY_A, offered: { publicKey: "not-a-key", continuity: DESC_B_FROM_A.continuity } }), "refuse", "offered-key-invalid"), "an offered key that is not Ed25519 → refuse, continuity or not");
  ok(is(ev({ pinned: null, offered: { publicKey: "AAAA" } }), "refuse", "offered-key-invalid"), "…and with no pin it is still not pinned (refuse, offered-key-invalid)");
  ok(is(ev({ pinned: null, offered: { publicKey: Buffer.from(KEY_A, "base64").toString("base64url") } }), "refuse", "offered-key-invalid"), "…a non-canonical encoding of a real key is not a key an agent would pin");
  ok(is(ev({ pinned: "garbage", offered: DESC_B_FROM_A }), "refuse", "pinned-key-invalid"), "a pinned value that is not a key cannot vouch → refuse (pinned-key-invalid)");
  for (const [what, input] of [["undefined", undefined], ["null", null], ["{}", {}], ["no publicKey", { pinned: KEY_A, offered: {} }], ["offered null", { pinned: KEY_A, offered: null }], ["offered a string", { pinned: KEY_A, offered: "x" }]] as const) {
    let r: any = null, threw = false;
    try { r = ev(input); } catch { threw = true; }
    ok(!threw && r?.action === "refuse" && r.reason === "offered-key-invalid", `garbage input (${what}) → refuse, never a throw`);
  }
  ok(["pin", "keep", "rotate", "refuse"].every((a) => typeof a === "string") && Object.keys(rot).sort().join(",") === "action,offeredKeyId,pinnedKeyId,reason",
    "the verdict shape is exactly {action, reason, offeredKeyId, pinnedKeyId}");
}

// ───────────────────────────── 3. a real agent
section("3. a real agent process: pins A, rotates to B on continuity, refuses C without it");

interface Mock {
  offered: Record<string, unknown> | null;
  pending: any[];
  results: Map<string, { status: string; message: string }>;
  logBodies: string[];
}
function startMock(state: Mock) {
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const url = (req.url ?? "").split("?")[0];
    let body = "";
    req.on("data", (c) => { body += c; });
    req.on("end", () => {
      const json = (o: any, code = 200) => { res.writeHead(code, { "Content-Type": "application/json" }); res.end(JSON.stringify(o)); };
      const identity = () => ({ agentId: "mock-agent-1", ...(state.offered ? { signingKey: state.offered } : {}) });
      if (url === "/api/agents/register") return json({ message: "Registered", ...identity() });
      if (url === "/api/agents/heartbeat") return json({ message: "ok", ...identity() });
      if (url === "/api/agents/config") return json({ config: {}, configUpdatedAt: "2026-09-21T00:00:00.000Z" });
      if (url === "/api/agents/logs") { state.logBodies.push(body); return json({ ok: true }); }
      if (url === "/api/agents/actions/pending") { const out = state.pending; state.pending = []; return json({ actions: out }); }
      if (url.startsWith("/api/agents/actions/") && url.endsWith("/result")) {
        const id = decodeURIComponent(url.split("/")[4]);
        try { const p = JSON.parse(body || "{}"); state.results.set(id, { status: p.status, message: p.result?.message ?? "" }); } catch { /* not JSON */ }
        return json({ ok: true });
      }
      return json({});
    });
  });
  return new Promise<{ port: number; close: () => Promise<void> }>((resolve) => {
    server.listen(0, "127.0.0.1", () => resolve({ port: (server.address() as any).port, close: () => new Promise<void>((r) => server.close(() => r())) }));
  });
}
function installedAgentDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "exsiem-keycont-agent-"));
  for (const name of RUNTIME_JS) copyFileSync(join(AGENT_SRC, name), join(dir, name));
  return dir;
}
async function runAgent(mockPort: number, dir: string, until: () => boolean, deadlineMs: number) {
  const child: ChildProcess = spawn(process.execPath, ["exsiem-agent.js"], {
    cwd: dir,
    env: {
      ...process.env,
      EXSIEM_URL: `http://127.0.0.1:${mockPort}`, EXSIEM_API_KEY: "exs_testonlykey_notasecret", EXSIEM_AGENT_NAME: "continuity-probe",
      ACTION_POLL_SECS: "1", EXSIEM_SERVICE_MANAGED: "1",
      ENABLE_FIM: "false", ENABLE_SCA: "false", ENABLE_INVENTORY: "false", ENABLE_ROOTCHECK: "false", ENABLE_NETWORK_MONITOR: "false",
      ENABLE_ACTIVE_RESPONSE: "false", ENABLE_REMOTE_UPGRADE: "true",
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
  await new Promise((r) => setTimeout(r, 1500));
  try { child.kill("SIGKILL"); } catch { /* already gone */ }
  return out;
}
const readAgentConfig = (dir: string) => { try { return JSON.parse(readFileSync(join(dir, "agent-config.json"), "utf8")); } catch { return null; } };
const wireAction = (id: string, signer: (c: string) => string) => {
  const createdAt = new Date().toISOString();
  const input = { agentId: "mock-agent-1", actionType: "block_ip", params: { ip: "203.0.113.9" }, createdAt, ttlSecs: 900 };
  // v1 and v2, both made by `signer`, as the real route sends them.
  const v2 = { kind: "action" as const, id, agentId: "mock-agent-1", type: "block_ip", params: { ip: "203.0.113.9" }, createdAt, ttlSecs: 900 };
  return {
    id, actionType: "block_ip", params: { ip: "203.0.113.9" }, reason: "gate", ttlSecs: 900, createdAt, signature: "x".repeat(64),
    sigEd25519: signer(canonicalActionPayload(input)),
    expiresAt: new Date(agentCommandExpiresAtMs(createdAt, 900)).toISOString(), sigEd25519V2: signer(canonicalAgentCommandV2(v2)),
  };
};
const signWith = (seed: string) => (c: string) => withSeeds(seed, undefined, () => signAgentPayload(c));
const eventsIn = (bodies: string[], event: string) => bodies.filter((b) => b.includes(`"${event}"`) || b.includes(event));

{
  const dir = installedAgentDir();
  try {
    // Run 1: nothing pinned; the server offers A → pinned on first contact.
    {
      const state: Mock = { offered: DESC_A, pending: [], results: new Map(), logBodies: [] };
      const mock = await startMock(state);
      await runAgent(mock.port, dir, () => readAgentConfig(dir)?.serverSigningKey === KEY_A && eventsIn(state.logBodies, "signing-key-pinned").length > 0, 40_000);
      await mock.close();
      ok(readAgentConfig(dir)?.serverSigningKey === KEY_A, `run 1: the agent pinned key A (${ID_A}) on first contact`);
      ok(eventsIn(state.logBodies, "signing-key-pinned").length > 0, "run 1: …and reported signing-key-pinned");
    }
    // Run 2: A is pinned; the server offers B with continuity from A → rotate.
    {
      const state: Mock = { offered: DESC_B_FROM_A, pending: [wireAction("act-signed-by-B", signWith(SEED_B))], results: new Map(), logBodies: [] };
      const mock = await startMock(state);
      const out = await runAgent(mock.port, dir,
        () => (eventsIn(state.logBodies, "signing-key-rotated").length > 0 || eventsIn(state.logBodies, "signing-key-mismatch").length > 0) && state.results.size >= 1, 40_000);
      await mock.close();
      const cfg = readAgentConfig(dir);
      ok(cfg?.serverSigningKey === KEY_B, `run 2 (rotate): agent-config.json now pins key B (${ID_B}) — persisted, not just in memory (got ${cfg?.serverSigningKey ? keyIdOf(cfg.serverSigningKey) : "nothing"})`);
      ok(new RegExp(`\\[signing\\].*[Rr]otated.*${ID_A}.*${ID_B}`).test(out), "run 2 (rotate): the rotation is logged, naming the old and new key ids");
      const rotated = eventsIn(state.logBodies, "signing-key-rotated");
      ok(rotated.length > 0 && rotated.some((b) => /agent-health/.test(b) && b.includes(`"previousKeyId":"${ID_A}"`) && b.includes(`"keyId":"${ID_B}"`)),
        "run 2 (rotate): reported to the SIEM as an agent-health signing-key-rotated event with metadata.previousKeyId (old) and metadata.keyId (new)");
      ok(eventsIn(state.logBodies, "signing-key-mismatch").length === 0, "run 2 (rotate): NO signing-key-mismatch tamper event — a verified rotation is not tamper");
      const r = state.results.get("act-signed-by-B");
      ok(r?.status === "failed" && /active response is disabled/.test(r.message) && !/refused:/.test(r.message),
        `run 2 (rotate): an action signed by B passes verification under the rotated pin and reaches the permission check (${r?.message ?? "no result"})`);
    }
    // Run 3: B is pinned; the server offers C with NO continuity → refuse, as today.
    {
      const state: Mock = { offered: DESC_C, pending: [wireAction("act-signed-by-C", signWith(SEED_C))], results: new Map(), logBodies: [] };
      const mock = await startMock(state);
      const out = await runAgent(mock.port, dir, () => eventsIn(state.logBodies, "signing-key-mismatch").length > 0 && state.results.size >= 1, 40_000);
      await mock.close();
      ok(readAgentConfig(dir)?.serverSigningKey === KEY_B, "run 3 (refuse): the pin is still B — a key with no continuity does not move it");
      ok(new RegExp(`server offers signing key ${ID_C}, but this agent pins ${ID_B}`).test(out) && /impersonation/.test(out),
        "run 3 (refuse): the mismatch is logged naming both keys, as before");
      ok(eventsIn(state.logBodies, "signing-key-mismatch").some((b) => /agent-tamper/.test(b)), "run 3 (refuse): …and reported as an agent-tamper signing-key-mismatch event");
      ok(eventsIn(state.logBodies, "signing-key-rotated").length === 0, "run 3 (refuse): no signing-key-rotated event");
      const r = state.results.get("act-signed-by-C");
      ok(r?.status === "failed" && /^refused: .*does not verify/.test(r.message), `run 3 (refuse): an action signed by C is refused under the B pin (${r?.message ?? "no result"})`);
      ok(new RegExp(`Signing\\s*:\\s*server key pinned \\(${ID_B}\\)`).test(out), "run 3: the startup banner names B as the pinned key");
    }
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

console.log(`\n═══════════════════════════════════════════════════`);
console.log(`  Agent signing key continuity: ${passed} passed, ${failed} failed`);
console.log(`═══════════════════════════════════════════════════`);
if (failed > 0) { failures.forEach((f) => console.log(`  ❌ ${f}`)); process.exit(1); }
console.log("\n✅ The server's signing key rotates without a reinstall, and only when the old key vouches for the new one.");
process.exit(0);
