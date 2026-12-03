/**
 * Asymmetric signing of everything the server tells an endpoint agent to act on.
 *
 * Before this, an upgrade manifest and an add-on manifest carried an HMAC the
 * agent could verify only by holding the server's manifest key — copied onto
 * every endpoint, so one compromised endpoint could sign for the fleet — and an
 * action carried an HMAC the agent could not verify at all. Now each of the
 * three carries an Ed25519 signature (server/agentSigning.ts) over the SAME
 * canonical string, and the agent verifies it against the server's public key
 * pinned as `serverSigningKey` (baked in by the installer, or pinned on first
 * contact). No server secret leaves the server.
 *
 * What this gate proves END TO END — the server module signs, the AGENT module
 * verifies, with the real agent process where the behaviour lives there:
 *   1. the key: derived deterministically, descriptor carries nothing private,
 *      NOT derivable from the manifest token an endpoint may hold
 *   2. upgrade manifest: verifies on the agent; tampered / other key / stripped
 *      refused; the HMAC token is an additional check, never a substitute
 *   3. add-on manifest: the same through the sidecar provisioner
 *   4. actions: verifies bound to THIS agent's id; tampered / other agent /
 *      other key / unsigned refused, the canonical form matches the server's
 *   5. a real agent: pins the offered key on first contact (TOFU), refuses an
 *      unsigned or foreign-signed action BEFORE the permission check and
 *      reports it, records a remote push of the key as tamper, keeps a baked
 *      pin against a server offering another key, and — with no key pinned —
 *      behaves as before and says so once
 *   6. the installer bakes the key into every generated config
 *   7. the stale .old-<digits> images a Windows rollback leaves behind are
 *      swept on a marker-less start, bounded and logged
 *   8. GET /api/agents/signing-key is agent-authenticated and returns only the
 *      public descriptor
 *
 * Run: npx tsx tests/agent-signing-ed25519.test.ts
 */

process.env.FIELD_ENCRYPTION_KEY ||= "gate-master-key-0123456789abcdef0123456789abcdef";
process.env.SESSION_SECRET ||= "gate-session-secret-0123456789abcdef";
process.env.DATABASE_URL ||= "postgresql://unused:unused@127.0.0.1:1/unused";
process.env.EXSIEM_OFFLINE ||= "true";

import { createServer, request as httpRequest, type IncomingMessage, type ServerResponse } from "http";
import { spawn, type ChildProcess } from "child_process";
import { createRequire } from "module";
import { createHash, createHmac, createPrivateKey, createPublicKey, generateKeyPairSync, hkdfSync, sign as edSign } from "crypto";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "fs";
import { gunzipSync } from "zlib";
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

const {
  agentSigningPublicKeyBase64, agentSigningKeyId, agentSigningKeyDescriptor, signAgentPayload, verifyAgentPayload,
  signingKeyIdOf, isEd25519PublicKeyBase64, AGENT_SIGNING_KEY_INFO,
} = await import("../server/agentSigning");
const { effectiveManifestVerifyToken, canonicalActionPayload, computeActionSigEd25519, computeActionSignature, canonicalizeParams } = await import("../server/activeResponse");
const { buildAgentSeaManifest, buildAgentVersionManifest, canonicalManifest: serverCanonicalManifest } = await import("../server/agentVersion");
const { buildAgentAddonsManifest, KNOWN_ADDONS } = await import("../server/agentAddons");
const { generateInstaller, installerSigningKey, RUNTIME_JS } = await import("../server/agentInstaller");
const { registerAgentSigningRoutes } = await import("../server/routes/agentSigning");
const { signAgentConfig } = await import("../server/agentConfig");
const { canonicalAgentCommandV2, signAgentCommandV2 } = await import("../server/agentCommandSigning");

const selfupdate = requireCjs("../agent/exsiem-selfupdate.js");
const ktelfetch = requireCjs("../agent/exsiem-ktelfetch.js");
const actions = requireCjs("../agent/exsiem-actions.js");

const SERVER_KEY = agentSigningPublicKeyBase64();
const SERVER_KEY_ID = agentSigningKeyId();

// ───────────────────────────── 1. the key
section("1. the server signing key");
{
  ok(isEd25519PublicKeyBase64(SERVER_KEY), "the public key is a canonical base64 Ed25519 SPKI (44 DER bytes)");
  ok(selfupdate.isEd25519PublicKey(SERVER_KEY), "…and the AGENT's validator agrees");
  ok(SERVER_KEY_ID === sha256(Buffer.from(SERVER_KEY, "base64")).slice(0, 8) && SERVER_KEY_ID.length === 8,
    "the key id is the first 8 hex of sha256 over the SPKI DER");
  ok(selfupdate.signingKeyIdOf(SERVER_KEY) === SERVER_KEY_ID && signingKeyIdOf(SERVER_KEY) === SERVER_KEY_ID,
    "…and server and agent compute the same id");

  // Ground truth for the derivation: HKDF of the master secret under the
  // module's label, appended to the Ed25519 PKCS8 prefix. Every manager in a
  // cluster shares the secret, so every manager derives this exact key.
  const seed = Buffer.from(hkdfSync("sha256", process.env.FIELD_ENCRYPTION_KEY!, "", AGENT_SIGNING_KEY_INFO, 32));
  const expected = createPublicKey(createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]), format: "der", type: "pkcs8" }))
    .export({ type: "spki", format: "der" }).toString("base64");
  ok(SERVER_KEY === expected, "the key is derived deterministically from the master secret (a cluster derives one pair, no operator step)");

  // The manifest token is the value the HMAC scheme hands to endpoints. If the
  // Ed25519 key were seeded from it, every token holder could sign for the
  // fleet — the exact weakness this replaces.
  const fromToken = (label: string) => {
    const s = Buffer.from(hkdfSync("sha256", effectiveManifestVerifyToken(), "", label, 32));
    return createPublicKey(createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), s]), format: "der", type: "pkcs8" }))
      .export({ type: "spki", format: "der" }).toString("base64");
  };
  ok(fromToken(AGENT_SIGNING_KEY_INFO) !== SERVER_KEY && fromToken("exsiem-agent-manifest-v1") !== SERVER_KEY,
    "the key is NOT derivable from the manifest verify token an endpoint may hold");
  const prevDedicated = process.env.AGENT_MANIFEST_SIGNING_KEY;
  process.env.AGENT_MANIFEST_SIGNING_KEY = "a-dedicated-manifest-key-0123456789abcdef";
  ok(agentSigningPublicKeyBase64() === SERVER_KEY, "…and setting AGENT_MANIFEST_SIGNING_KEY does not change it (rotating the token does not un-pin a fleet)");
  if (prevDedicated === undefined) delete process.env.AGENT_MANIFEST_SIGNING_KEY; else process.env.AGENT_MANIFEST_SIGNING_KEY = prevDedicated;

  const d = agentSigningKeyDescriptor();
  ok(JSON.stringify(Object.keys(d).sort()) === JSON.stringify(["algorithm", "keyId", "publicKey"]) && d.algorithm === "ed25519" && d.publicKey === SERVER_KEY && d.keyId === SERVER_KEY_ID,
    "the descriptor handed to agents is exactly {publicKey, keyId, algorithm:'ed25519'} — nothing private");

  const sig = signAgentPayload("hello\nworld");
  ok(Buffer.from(sig, "base64").length === 64, "signAgentPayload yields a 64-byte Ed25519 signature (base64)");
  ok(verifyAgentPayload("hello\nworld", sig), "the server's verify helper accepts it");
  ok(!verifyAgentPayload("hello\nworld!", sig), "…refuses a changed payload");
  ok(!verifyAgentPayload("hello\nworld", sig, otherKey().publicKeyBase64), "…refuses it under another key");
  ok(!verifyAgentPayload("hello\nworld", "not-base64!!"), "…and a malformed signature is a failed verification, not a throw");

  // A different master secret is a different key: the cache keys on the secret.
  const prevMaster = process.env.FIELD_ENCRYPTION_KEY!;
  process.env.FIELD_ENCRYPTION_KEY = "another-master-key-fedcba9876543210fedcba9876543210";
  ok(agentSigningPublicKeyBase64() !== SERVER_KEY, "a different master secret derives a different key");
  process.env.FIELD_ENCRYPTION_KEY = prevMaster;
  ok(agentSigningPublicKeyBase64() === SERVER_KEY, "…and restoring it restores the key");
}

// ───────────────────────────── 2. upgrade manifest
section("2. upgrade manifest: signed by the server module, verified by the agent module");
{
  const dir = mkdtempSync(join(tmpdir(), "exsiem-sign-man-"));
  try {
    const exe = join(dir, "generic.exe");
    writeFileSync(exe, "MZ-hashable-bytes");
    const man = buildAgentSeaManifest(exe);
    ok(typeof man.signatureEd25519 === "string" && Buffer.from(man.signatureEd25519, "base64").length === 64,
      "the manifest carries signatureEd25519");
    ok(man.signingKeyId === SERVER_KEY_ID, "…and signingKeyId names the server's key");
    ok(typeof man.signature === "string" && man.signature.length === 64 &&
       man.signature === createHmac("sha256", effectiveManifestVerifyToken()).update(serverCanonicalManifest(man.version, man.files), "utf8").digest("hex"),
      "the legacy HMAC `signature` is still there and still correct (old agents keep working)");
    ok(selfupdate.verifyManifestSignature(man, effectiveManifestVerifyToken()), "…and the agent's HMAC verifier still accepts it");

    const v = selfupdate.verifyManifestEd25519(man, SERVER_KEY);
    ok(v.ok === true && v.keyId === SERVER_KEY_ID, "the AGENT verifies the server's Ed25519 signature with the public key");
    ok(selfupdate.canonicalManifest(man.version, man.files) === serverCanonicalManifest(man.version, man.files),
      "over the one canonical string both sides build identically");

    const tamperedVersion = selfupdate.verifyManifestEd25519({ ...man, version: "0.0.1" }, SERVER_KEY);
    ok(!tamperedVersion.ok && tamperedVersion.reason === "invalid", "a manifest whose version was altered is refused (invalid)");
    const tamperedHash = selfupdate.verifyManifestEd25519({ ...man, files: [{ ...man.files[0], sha256: sha256("evil") }] }, SERVER_KEY);
    ok(!tamperedHash.ok, "a manifest whose file hash was altered is refused");
    const stripped = selfupdate.verifyManifestEd25519({ ...man, signatureEd25519: undefined }, SERVER_KEY);
    ok(!stripped.ok && stripped.reason === "no-ed25519-signature", "a manifest with the Ed25519 signature stripped is refused (no-ed25519-signature)");

    const other = otherKey();
    const foreign = { ...man, signatureEd25519: other.sign(serverCanonicalManifest(man.version, man.files)), signingKeyId: other.keyId };
    const vf = selfupdate.verifyManifestEd25519(foreign, SERVER_KEY);
    ok(!vf.ok && vf.reason === "other-key" && vf.signingKeyId === other.keyId, "a manifest signed by a different key is refused (other-key), naming both ids");
    const foreignLying = { ...foreign, signingKeyId: SERVER_KEY_ID };
    ok(!selfupdate.verifyManifestEd25519(foreignLying, SERVER_KEY).ok, "…and a foreign signature claiming the server's key id is still refused — the id only picks the message");
    ok(selfupdate.verifyManifestEd25519(foreign, other.publicKeyBase64).ok, "(sanity: the foreign manifest verifies under the foreign key, so the refusal is about the key, not the signature)");
    ok(!selfupdate.verifyManifestEd25519(man, "not-a-key").ok && selfupdate.verifyManifestEd25519(man, "not-a-key").reason === "pinned-key-invalid",
      "an unusable pinned key refuses everything and says the key is the problem");

    const empty = buildAgentSeaManifest(null);
    ok(selfupdate.verifyManifestEd25519(empty, SERVER_KEY).ok, "the empty (not-built-yet) SEA manifest is signed and verifies the same way");
    const full = buildAgentVersionManifest(AGENT_SRC);
    ok(full.files.length > 30 && selfupdate.verifyManifestEd25519(full, SERVER_KEY).ok, `the real runtime manifest (${full.files.length} files) verifies too`);
  } finally { rmSync(dir, { recursive: true, force: true }); }

  // Through the module's pipeline on real temp dirs: what actually gates a swap.
  function harness(o: { manifest: (canonical: string, files: any[]) => any; serverSigningKey?: string | null; verifyToken?: string | null; allowUnsignedUpgrade?: boolean }) {
    const root = mkdtempSync(join(tmpdir(), "exsiem-sign-upd-"));
    const installDir = join(root, "install");
    mkdirSync(installDir, { recursive: true });
    writeFileSync(join(installDir, "probe.txt"), "OLD");
    const content = "NEW";
    const files = [{ name: "probe.txt", sha256: sha256(content), size: 3 }];
    const canonical = selfupdate.canonicalManifest("99.0.0", files);
    const events: any[] = [];
    const logs: string[] = [];
    const su = selfupdate.createSelfUpdate({
      currentVersion: "1.0.0", installDir, stagingDir: join(root, "s"), backupDir: join(root, "b"), markerPath: join(root, "m"),
      enabled: true,
      verifyToken: o.verifyToken ?? null,
      allowUnsignedUpgrade: o.allowUnsignedUpgrade ?? false,
      serverSigningKey: o.serverSigningKey === undefined ? SERVER_KEY : o.serverSigningKey,
      fetchManifest: async () => ({ version: "99.0.0", files, ...o.manifest(canonical, files) }),
      downloadFile: async (_n: string, dest: string) => writeFileSync(dest, content),
      emit: (e: any) => events.push(e), log: (m: string) => logs.push(m), restart: () => {},
    });
    return { su, events, logs, read: () => readFileSync(join(installDir, "probe.txt"), "utf8"), cleanup: () => rmSync(root, { recursive: true, force: true }) };
  }
  const hmacOf = (canonical: string) => createHmac("sha256", "the-operators-token").update(canonical, "utf8").digest("hex");

  {
    const h = harness({ manifest: (c) => ({ signature: "unsigned", signatureEd25519: signAgentPayload(c), signingKeyId: SERVER_KEY_ID }) });
    const r = await h.su.check();
    ok(r.status === "applied" && h.read() === "NEW", `pinned key + server-signed manifest, no token, no waiver → applied (${r.status})`);
    h.cleanup();
  }
  {
    const h = harness({ manifest: (c) => ({ signature: "unsigned", signatureEd25519: signAgentPayload(c + "\ntampered"), signingKeyId: SERVER_KEY_ID }) });
    const r = await h.su.check();
    ok(r.status === "verify-failed" && r.reason === "bad-signature" && h.read() === "OLD",
      `a tampered manifest is refused with verify-failed / bad-signature and nothing is swapped (${r.status}/${r.reason})`);
    const ev = h.events.find((e) => e.metadata?.event === "verify-failure");
    ok(!!ev && ev.level === "error" && ev.metadata.reason === "bad-signature" && /does not verify/.test(ev.message),
      "…reported as an error-level verify-failure event, the same reporting as an HMAC failure");
    h.cleanup();
  }
  {
    const other = otherKey();
    const h = harness({ manifest: (c) => ({ signature: "unsigned", signatureEd25519: other.sign(c), signingKeyId: other.keyId }) });
    const r = await h.su.check();
    ok(r.status === "verify-failed" && r.reason === "bad-signature" && r.detail === "other-key" && h.read() === "OLD",
      "a manifest signed by a different key is refused and nothing is swapped");
    ok(h.events.some((e) => e.metadata?.event === "verify-failure" && new RegExp(`signed by key ${other.keyId}`).test(e.message) && /rotated/.test(e.message)),
      "…and the event names the foreign key id and what to do if the server's key was rotated");
    h.cleanup();
  }
  {
    const h = harness({ manifest: () => ({ signature: "unsigned" }) });
    const r = await h.su.check();
    ok(r.status === "verify-failed" && r.reason === "bad-signature" && r.detail === "no-ed25519-signature" && h.read() === "OLD",
      "a manifest with NO Ed25519 signature is refused once a key is pinned (an older or stripped server does not get to upgrade a pinned agent)");
    h.cleanup();
  }
  {
    const h = harness({ verifyToken: "the-operators-token", manifest: (c) => ({ signature: "0".repeat(64), signatureEd25519: signAgentPayload(c), signingKeyId: SERVER_KEY_ID }) });
    const r = await h.su.check();
    ok(r.status === "verify-failed" && r.reason === "signature" && h.read() === "OLD",
      "with a token ALSO configured, a bad HMAC still refuses (the token stays an additional check)");
    h.cleanup();
  }
  {
    const h = harness({ verifyToken: "the-operators-token", manifest: (c) => ({ signature: hmacOf(c), signatureEd25519: signAgentPayload(c), signingKeyId: SERVER_KEY_ID }) });
    const r = await h.su.check();
    ok(r.status === "applied" && h.read() === "NEW", "…and a good HMAC beside a good Ed25519 signature applies");
    h.cleanup();
  }
  {
    const h = harness({ serverSigningKey: null, manifest: (c) => ({ signature: "unsigned", signatureEd25519: signAgentPayload(c), signingKeyId: SERVER_KEY_ID }) });
    const r = await h.su.check();
    ok(r.status === "verify-failed" && r.reason === "no-verify-token" && h.read() === "OLD",
      "with NO key pinned, today's rule stands: no token and no waiver → verify-failed / no-verify-token");
    ok(h.logs.some((m) => /no server signing key is pinned yet/.test(m)) && h.logs.filter((m) => /no server signing key is pinned yet/.test(m)).length === 1,
      "…and the agent says once that the key is not pinned yet");
    await h.su.check();
    ok(h.logs.filter((m) => /no server signing key is pinned yet/.test(m)).length === 1, "(once — a second check does not repeat it)");
    h.cleanup();
  }
}

// ───────────────────────────── 3. add-on manifest
section("3. add-on manifest: signed by the server module, verified by the sidecar provisioner");
{
  const dist = mkdtempSync(join(tmpdir(), "exsiem-sign-addons-"));
  try {
    const ebpf = KNOWN_ADDONS.find((a) => a.os === "linux" && a.arch === "amd64")!;
    writeFileSync(join(dist, ebpf.name), "EBPF-BINARY-BYTES");
    const man = buildAgentAddonsManifest(dist);
    ok(typeof man.signatureEd25519 === "string" && man.signingKeyId === SERVER_KEY_ID, "the add-ons manifest carries signatureEd25519 + signingKeyId");
    ok(man.signature === createHmac("sha256", effectiveManifestVerifyToken()).update(ktelfetch.canonicalAddonsManifest(man.version, man.addons), "utf8").digest("hex"),
      "…beside the legacy HMAC, still correct");
    ok(ktelfetch.verifyAddonsManifestEd25519(man, SERVER_KEY).ok, "the AGENT's provisioner verifies it with the public key");
    ok(!ktelfetch.verifyAddonsManifestEd25519({ ...man, addons: [{ ...man.addons[0], sha256: sha256("rogue") }] }, SERVER_KEY).ok,
      "a manifest whose binary hash was altered is refused");
    const other = otherKey();
    const vf = ktelfetch.verifyAddonsManifestEd25519({ ...man, signatureEd25519: other.sign(ktelfetch.canonicalAddonsManifest(man.version, man.addons)), signingKeyId: other.keyId }, SERVER_KEY);
    ok(!vf.ok && vf.reason === "other-key", "a manifest signed by a different key is refused");

    // Through ensure(): what gates the root-privileged binary.
    const provision = async (manifest: any, serverSigningKey: string | null) => {
      const installDir = mkdtempSync(join(tmpdir(), "exsiem-sign-sidecar-"));
      const events: any[] = [];
      const prov = ktelfetch.createSidecarProvisioner({
        installDir, platform: "linux", arch: "x64", enabled: true,
        verifyToken: null, allowUnsignedManifest: false, serverSigningKey,
        fetchAddonsManifest: async () => manifest,
        downloadAddon: async (_n: string, dest: string) => writeFileSync(dest, "EBPF-BINARY-BYTES"),
        emit: (e: any) => events.push(e),
      });
      const r = await prov.ensure();
      const installed = existsSync(join(installDir, ebpf.name));
      rmSync(installDir, { recursive: true, force: true });
      return { r, installed, events };
    };
    const good = await provision(man, SERVER_KEY);
    ok(good.r.status === "installed" && good.installed, `pinned key + server-signed add-ons manifest, no token → installed (${good.r.status})`);
    const bad = await provision({ ...man, signatureEd25519: signAgentPayload("something else") }, SERVER_KEY);
    ok(bad.r.status === "verify-failed" && bad.r.reason === "bad-signature" && !bad.installed,
      `a tampered add-ons manifest → verify-failed / bad-signature and NOTHING is installed (${bad.r.status}/${bad.r.reason})`);
    ok(bad.events.some((e) => e.metadata?.event === "verify-failure" && e.metadata.reason === "bad-signature"), "…reported as a verify-failure event");
    const none = await provision(man, null);
    ok(none.r.status === "verify-failed" && none.r.reason === "no-verify-token", "with NO key pinned, today's no-verify-token rule stands");
  } finally { rmSync(dist, { recursive: true, force: true }); }
}

// ───────────────────────────── 4. actions
section("4. actions: signed by the server, verified by the agent bound to its own id");
{
  // Now, not a fixed date: the agent checks the signed expiry against its clock.
  const createdAt = new Date();
  const input = { agentId: "agent-1", actionType: "block_ip", params: { ip: "203.0.113.9" }, createdAt, ttlSecs: 900 };
  const sigEd25519 = computeActionSigEd25519(input);
  const v2Input = { kind: "action" as const, id: "act-1", agentId: "agent-1", type: "block_ip", params: { ip: "203.0.113.9" }, createdAt, ttlSecs: 900 };
  // What GET /api/agents/actions/pending emits (res.json turns the Date into its ISO string):
  // v1 for agents installed before v2, and the v2 fields this agent requires
  // (tests/agent-command-signature-binds-id.test.ts covers v2 itself).
  const wire = { id: "act-1", actionType: "block_ip", params: { ip: "203.0.113.9" }, reason: "gate", ttlSecs: 900, createdAt: createdAt.toISOString(), signature: computeActionSignature(input), sigEd25519, ...signAgentCommandV2(v2Input) };
  ok(Buffer.from(sigEd25519, "base64").length === 64, "sigEd25519 is a 64-byte Ed25519 signature");
  ok(actions.canonicalActionPayload(wire, "agent-1") === canonicalActionPayload(input),
    "the agent builds the SAME canonical string the server signs (and the HMAC covers)");
  ok(actions.canonicalizeParams({ b: 2, a: { z: 1 } }) === canonicalizeParams({ b: 2, a: { z: 1 } }), "…with the same params canonicalization");
  ok(actions.verifyActionEd25519(wire, "agent-1", SERVER_KEY).ok === true, "the AGENT verifies the server's action signature with the public key");
  const v1only = actions.verifyActionEd25519({ ...wire, sigEd25519V2: undefined }, "agent-1", SERVER_KEY);
  ok(!v1only.ok && /version-1/.test(v1only.reason), "…and requires the version-2 signature: the v1 one alone is refused");
  const tampered = actions.verifyActionEd25519({ ...wire, params: { ip: "203.0.113.99" } }, "agent-1", SERVER_KEY);
  ok(!tampered.ok && /does not verify/.test(tampered.reason), "an action whose params were altered is refused");
  ok(!actions.verifyActionEd25519({ ...wire, ttlSecs: 3600 }, "agent-1", SERVER_KEY).ok, "…so is one whose TTL was widened");
  ok(!actions.verifyActionEd25519({ ...wire, actionType: "kill_process", params: { pid: 1 } }, "agent-1", SERVER_KEY).ok, "…or whose type was changed");
  ok(!actions.verifyActionEd25519(wire, "agent-2", SERVER_KEY).ok, "an action signed for ANOTHER agent is refused here (no cross-endpoint replay)");
  const other = otherKey();
  const foreign = { ...wire, sigEd25519: other.sign(canonicalActionPayload(input)), sigEd25519V2: other.sign(canonicalAgentCommandV2(v2Input)) };
  ok(!actions.verifyActionEd25519(foreign, "agent-1", SERVER_KEY).ok, "an action signed by a different key is refused");
  const unsigned = actions.verifyActionEd25519({ ...wire, sigEd25519: undefined, sigEd25519V2: undefined }, "agent-1", SERVER_KEY);
  ok(!unsigned.ok && /carries no Ed25519 signature/.test(unsigned.reason) && new RegExp(SERVER_KEY_ID).test(unsigned.reason),
    "an action with no Ed25519 signature is refused, naming the pinned key");
  const noId = actions.verifyActionEd25519(wire, null, SERVER_KEY);
  ok(!noId.ok && /does not know its agent id/.test(noId.reason), "with the agent id not yet known the action is refused, saying why");
  const badKey = actions.verifyActionEd25519(wire, "agent-1", "garbage");
  ok(!badKey.ok && /not a valid Ed25519 public key/.test(badKey.reason), "an unusable pinned key refuses, naming the config problem");
  ok(!actions.verifyActionEd25519({ ...wire, sigEd25519V2: "!!" }, "agent-1", SERVER_KEY).ok, "a malformed signature is a refusal, never a throw");
}

// ───────────────────────────── 5. a real agent
section("5. a real agent process: pins on first contact, refuses before permitting, keeps its pin");

interface Mock {
  offeredKey: string | null;                 // what register/heartbeat offer as signingKey
  pushConfig: Record<string, unknown>;       // what /api/agents/config pushes
  pending: any[];                            // handed once, on the first poll
  results: Map<string, { status: string; message: string }>;
  logBodies: string[];
  polls: number;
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
      // Signed like the real route (server/agentConfig.ts signAgentConfig): a
      // pinned agent now refuses an UNSIGNED document outright, and what (a)
      // proves is that a push the server DID sign still may not carry the key.
      // tests/agent-signed-queries-config.test.ts covers the unsigned case.
      if (url === "/api/agents/config") {
        const doc = { agentId: "mock-agent-1", config: state.pushConfig, configUpdatedAt: "2026-09-21T00:00:00.000Z" };
        return json({ config: doc.config, configUpdatedAt: doc.configUpdatedAt, ...signAgentConfig(doc) });
      }
      if (url === "/api/agents/logs") { state.logBodies.push(body); return json({ ok: true }); }
      if (url === "/api/agents/actions/pending") {
        state.polls++;
        const out = state.pending; state.pending = [];
        return json({ actions: out });
      }
      if (url.startsWith("/api/agents/actions/") && url.endsWith("/result")) {
        const id = decodeURIComponent(url.split("/")[4]);
        try { const p = JSON.parse(body || "{}"); state.results.set(id, { status: p.status, message: p.result?.message ?? "" }); } catch {}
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
  const dir = mkdtempSync(join(tmpdir(), "exsiem-sign-agent-"));
  for (const name of RUNTIME_JS) copyFileSync(join(AGENT_SRC, name), join(dir, name));
  return dir;
}
// Runs the agent until `until()` holds (checked every 500ms) or the deadline.
async function runAgent(env: Record<string, string>, mockPort: number, dir: string, until: () => boolean, deadlineMs: number) {
  const child: ChildProcess = spawn(process.execPath, ["exsiem-agent.js"], {
    cwd: dir,
    env: {
      ...process.env,
      EXSIEM_URL: `http://127.0.0.1:${mockPort}`, EXSIEM_API_KEY: "exs_testonlykey_notasecret", EXSIEM_AGENT_NAME: "signing-probe",
      ACTION_POLL_SECS: "1", EXSIEM_SERVICE_MANAGED: "1",
      ENABLE_FIM: "false", ENABLE_SCA: "false", ENABLE_INVENTORY: "false", ENABLE_ROOTCHECK: "false", ENABLE_NETWORK_MONITOR: "false",
      ENABLE_ACTIVE_RESPONSE: "false", ENABLE_REMOTE_UPGRADE: "true",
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
  await new Promise((r) => setTimeout(r, 1500));
  try { child.kill("SIGKILL"); } catch {}
  return out;
}
const wireAction = (id: string, actionType: string, params: Record<string, unknown>, signer: ((c: string) => string) | null) => {
  const createdAt = new Date().toISOString();
  const input = { agentId: "mock-agent-1", actionType, params, createdAt, ttlSecs: 900 };
  // v1 and v2, both made by `signer`, as the real route sends them.
  const v2 = { kind: "action" as const, id, agentId: "mock-agent-1", type: actionType, params, createdAt, ttlSecs: 900 };
  return {
    id, actionType, params, reason: "gate", ttlSecs: 900, createdAt, signature: "x".repeat(64),
    ...(signer ? { sigEd25519: signer(canonicalActionPayload(input)), expiresAt: signAgentCommandV2(v2).expiresAt, sigEd25519V2: signer(canonicalAgentCommandV2(v2)) } : {}),
  };
};
const readAgentConfig = (dir: string) => { try { return JSON.parse(readFileSync(join(dir, "agent-config.json"), "utf8")); } catch { return null; } };

// (a) no key baked; the server offers one; a rogue push and three actions
{
  const attacker = otherKey();
  const state: Mock = {
    offeredKey: SERVER_KEY, pushConfig: { serverSigningKey: attacker.publicKeyBase64 }, polls: 0, logBodies: [], results: new Map(),
    pending: [
      wireAction("act-foreign", "block_ip", { ip: "203.0.113.9" }, attacker.sign),
      wireAction("act-unsigned", "block_ip", { ip: "203.0.113.9" }, null),
      wireAction("act-good", "block_ip", { ip: "203.0.113.9" }, signAgentPayload),
    ],
  };
  const mock = await startMock(state);
  const dir = installedAgentDir();
  try {
    const out = await runAgent({}, mock.port, dir, () => state.results.size >= 3 && state.logBodies.some((b) => /remote-signing-key/.test(b)), 40_000);
    const cfg = readAgentConfig(dir);
    ok(cfg?.serverSigningKey === SERVER_KEY, "with no key baked in, the agent PINS the key the server offered on first contact into agent-config.json");
    ok(new RegExp(`Pinned the server's Ed25519 signing key ${SERVER_KEY_ID}`).test(out) && /trust-on-first-use/.test(out),
      "…and logs it once, stated as trust-on-first-use");
    ok(state.logBodies.some((b) => /signing-key-pinned/.test(b)), "…and reports the pin to the SIEM as an agent-health event");
    ok(state.polls > 0 && state.results.size === 3, `the three actions were polled and every one got a result (${state.results.size}/3 after ${state.polls} polls)`);
    const foreign = state.results.get("act-foreign"), unsigned = state.results.get("act-unsigned"), good = state.results.get("act-good");
    ok(foreign?.status === "failed" && /^refused: .*does not verify/.test(foreign.message),
      `an action signed by another key is REFUSED with an explicit failed result the server records (${foreign?.message})`);
    ok(unsigned?.status === "failed" && /^refused: .*carries no Ed25519 signature/.test(unsigned.message),
      `an unsigned action is refused the same way, naming the pinned key (${unsigned?.message})`);
    ok(good?.status === "failed" && /active response is disabled/.test(good.message) && !/refused:/.test(good.message),
      `a server-signed action passes the signature check and reaches the PERMISSION check (active response is off here) — so verification comes first and a valid signature is accepted (${good?.message})`);
    ok(state.logBodies.some((b) => /remote-signing-key/.test(b) && /agent-tamper/.test(b)),
      "a remote config push carrying serverSigningKey is reported as an agent-tamper event");
    ok(readAgentConfig(dir)?.serverSigningKey === SERVER_KEY, "…and the pinned key is unchanged by it");
    ok(/Signing\s*:\s*no server key pinned yet/.test(out), "the startup banner said no key was pinned yet");
  } finally { await mock.close(); rmSync(dir, { recursive: true, force: true }); }
}

// (b) a key baked in; the server offers a DIFFERENT one
{
  const baked = otherKey();
  const state: Mock = {
    offeredKey: SERVER_KEY, pushConfig: {}, polls: 0, logBodies: [], results: new Map(),
    pending: [
      wireAction("act-server", "block_ip", { ip: "203.0.113.9" }, signAgentPayload),
      wireAction("act-baked", "block_ip", { ip: "203.0.113.9" }, baked.sign),
    ],
  };
  const mock = await startMock(state);
  const dir = installedAgentDir();
  writeFileSync(join(dir, "agent-config.json"), JSON.stringify({ serverSigningKey: baked.publicKeyBase64 }));
  try {
    const out = await runAgent({}, mock.port, dir, () => state.results.size >= 2 && state.logBodies.some((b) => /signing-key-mismatch/.test(b)), 40_000);
    ok(readAgentConfig(dir)?.serverSigningKey === baked.publicKeyBase64, "a pinned key is NOT replaced by the key the server offers");
    ok(new RegExp(`server offers signing key ${SERVER_KEY_ID}, but this agent pins ${baked.keyId}`).test(out) && /impersonation/.test(out),
      "…the mismatch is logged, naming both keys, rotation and impersonation");
    ok(state.logBodies.some((b) => /signing-key-mismatch/.test(b) && /agent-tamper/.test(b)), "…and reported to the SIEM as an agent-tamper event");
    const server = state.results.get("act-server"), bakedRes = state.results.get("act-baked");
    ok(server?.status === "failed" && /^refused: .*does not verify/.test(server.message),
      `an action the server signed with its (un-pinned) key is refused (${server?.message})`);
    ok(bakedRes?.status === "failed" && /active response is disabled/.test(bakedRes.message),
      `while one signed by the baked key passes verification to the permission check (${bakedRes?.message})`);
    ok(new RegExp(`Signing\\s*:\\s*server key pinned \\(${baked.keyId}\\)`).test(out), "the startup banner names the pinned key");
  } finally { await mock.close(); rmSync(dir, { recursive: true, force: true }); }
}

// (c) no key anywhere — today's behaviour, said once
{
  const state: Mock = {
    offeredKey: null, pushConfig: {}, polls: 0, logBodies: [], results: new Map(),
    pending: [wireAction("act-legacy", "block_ip", { ip: "203.0.113.9" }, null)],
  };
  const mock = await startMock(state);
  const dir = installedAgentDir();
  try {
    const out = await runAgent({}, mock.port, dir, () => state.results.size >= 1, 40_000);
    ok(readAgentConfig(dir) === null || readAgentConfig(dir).serverSigningKey === undefined, "with nothing offered, nothing is pinned");
    const legacy = state.results.get("act-legacy");
    ok(legacy?.status === "failed" && /active response is disabled/.test(legacy.message) && !/refused:/.test(legacy.message),
      `an unsigned action is handled as before — it reaches the permission check (${legacy?.message})`);
    // Once PER CHANNEL: the config pull and the live-query poll say it for
    // themselves (tests/agent-signed-queries-config.test.ts counts those), so
    // this counts the actions line alone.
    ok((out.match(/\[active-response\] no server signing key is pinned yet/g) || []).length === 1, "…and the agent says exactly once that no key is pinned yet");
  } finally { await mock.close(); rmSync(dir, { recursive: true, force: true }); }
}

// ───────────────────────────── 6. the installer
section("6. the installer bakes the key into every generated config");
{
  ok(installerSigningKey() === SERVER_KEY, "installerSigningKey() is the server's public key");
  const opts = { agentName: "host-1", apiKey: "exs_KEY_ABC", baseUrl: "https://siem.example.com" } as any;
  const files = RUNTIME_JS.map((name: string) => ({ name, content: Buffer.from("x") }));
  const text = (os: any) => generateInstaller(os, opts, files as any).body.toString("utf8");
  ok(text("linux").includes(`"serverSigningKey": "${SERVER_KEY}"`), "Linux installer: agent-config.json carries serverSigningKey");
  ok(generateInstaller("linux", { ...opts, apiKey: undefined, bootstrap: true }, files as any).body.toString("utf8").includes(`"serverSigningKey": "${SERVER_KEY}"`),
    "…so does the credential-free bootstrap script (the key is public; only the credential is not)");
  ok(text("macos").includes(`"serverSigningKey": "${SERVER_KEY}"`), "macOS installer: agent-config.json carries serverSigningKey");
  ok(text("windows-ps1").includes(`serverSigningKey = "${SERVER_KEY}"`), "Windows script: the config hashtable carries serverSigningKey");
  ok(text("docker").includes(`EXSIEM_SERVER_SIGNING_KEY: "${SERVER_KEY}"`), "Docker compose: EXSIEM_SERVER_SIGNING_KEY is set");
  const deb = generateInstaller("debian", opts, files as any).body;
  // ar: "!<arch>\n" then 60-byte member headers; find data.tar.gz and gunzip it.
  const dataHdr = deb.indexOf("data.tar.gz");
  const size = parseInt(deb.subarray(dataHdr + 48, dataHdr + 58).toString("ascii").trim(), 10);
  const data = gunzipSync(deb.subarray(dataHdr + 60, dataHdr + 60 + size)).toString("utf8");
  ok(data.includes(`"serverSigningKey": "${SERVER_KEY}"`), "Debian package: the 0600 conffile carries serverSigningKey");
}

// ───────────────────────────── 7. stale images
section("7. stale .old-<digits> images are swept on a marker-less start");
{
  const root = mkdtempSync(join(tmpdir(), "exsiem-sign-sweep-"));
  const installDir = join(root, "install");
  mkdirSync(installDir, { recursive: true });
  const logs: string[] = [];
  const mk = () => selfupdate.createSelfUpdate({
    currentVersion: "1.0.0", installDir, stagingDir: join(root, "s"), backupDir: join(root, "b"), markerPath: join(root, "m"),
    fetchManifest: async () => ({}), downloadFile: async () => {}, log: (m: string) => logs.push(m),
  });
  writeFileSync(join(installDir, "ExSIEMAgent.exe.old-1789950279976"), "stale");
  writeFileSync(join(installDir, "ExSIEMAgent.exe.old-1789950299999"), "stale");
  writeFileSync(join(installDir, "ExSIEMAgent.exe"), "live");
  writeFileSync(join(installDir, "notes.old-draft"), "keep");
  const r = mk().onStartup();
  ok(r.status === "no-marker" && Array.isArray(r.sweptStaleImages) && r.sweptStaleImages.length === 2, `both stale images are swept (${JSON.stringify(r.sweptStaleImages)})`);
  ok(!existsSync(join(installDir, "ExSIEMAgent.exe.old-1789950279976")) && !existsSync(join(installDir, "ExSIEMAgent.exe.old-1789950299999")), "…and are gone from disk");
  ok(existsSync(join(installDir, "ExSIEMAgent.exe")) && existsSync(join(installDir, "notes.old-draft")), "the live executable and a name that is not <name>.old-<digits> are untouched");
  ok(logs.filter((m) => /removed stale image ExSIEMAgent\.exe\.old-/.test(m)).length === 2, "each removal is logged");
  // Bounded: more than the cap is left for the next start, and the log says so.
  for (let i = 0; i < 25; i++) writeFileSync(join(installDir, `x.old-${1000 + i}`), "stale");
  const r2 = mk().onStartup();
  ok(r2.sweptStaleImages?.length === 20, `a sweep removes at most 20 per start (${r2.sweptStaleImages?.length})`);
  ok(logs.some((m) => /stopped at 20 files/.test(m)), "…and says the rest go on the next start");
  ok(mk().onStartup().sweptStaleImages?.length === 5, "…which it does");
  // With a marker present the boot path is the rollback logic, not the sweep.
  writeFileSync(join(installDir, "y.old-7"), "stale");
  writeFileSync(join(root, "m"), JSON.stringify({ fromVersion: "0.9.0", toVersion: "1.0.0", ts: new Date().toISOString(), files: [], attempts: 0 }));
  const r3 = mk().onStartup();
  ok(r3.status === "pending-confirm" && existsSync(join(installDir, "y.old-7")), "with an upgrade marker present, nothing is swept (an in-flight upgrade's images are the rollback's business)");
  rmSync(root, { recursive: true, force: true });
}

// ───────────────────────────── 8. the route
section("8. GET /api/agents/signing-key");
{
  const express = requireCjs("express");
  const app = express();
  const calls: string[] = [];
  registerAgentSigningRoutes(app, async (req: any, res: any) => {
    calls.push(String(req.headers.authorization || ""));
    if (req.headers.authorization === "Bearer good") return { id: "agent-1" };
    res.status(401).json({ message: "Missing or invalid API key" });
    return null;
  });
  const srv = app.listen(0, "127.0.0.1");
  await new Promise((r) => srv.once("listening", r));
  const port = (srv.address() as any).port;
  const get = (auth?: string) => new Promise<{ status: number; body: any }>((resolve, reject) => {
    const req = httpRequest({ host: "127.0.0.1", port, path: "/api/agents/signing-key", method: "GET", headers: auth ? { authorization: auth } : {} }, (res) => {
      let b = ""; res.on("data", (c) => { b += c; }); res.on("end", () => resolve({ status: res.statusCode || 0, body: JSON.parse(b || "{}") }));
    });
    req.on("error", reject); req.end();
  });
  const anon = await get();
  ok(anon.status === 401, "without an agent credential the route refuses (agent-authenticated, like /version)");
  const good = await get("Bearer good");
  ok(good.status === 200 && good.body.publicKey === SERVER_KEY && good.body.keyId === SERVER_KEY_ID && good.body.algorithm === "ed25519",
    "with one it returns {publicKey, keyId, algorithm:'ed25519'}");
  ok(JSON.stringify(Object.keys(good.body).sort()) === JSON.stringify(["algorithm", "keyId", "publicKey"]) && calls.length === 2, "…and nothing else");
  await new Promise<void>((r) => srv.close(() => r()));
}

console.log(`\n═══════════════════════════════════════════════════`);
console.log(`  Agent Ed25519 signing: ${passed} passed, ${failed} failed`);
console.log(`═══════════════════════════════════════════════════`);
if (failed > 0) { failures.forEach((f) => console.log(`  ❌ ${f}`)); process.exit(1); }
console.log("\n✅ All agent Ed25519 signing tests passed!");
process.exit(0);
