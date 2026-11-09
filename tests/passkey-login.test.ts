/**
 * Passkeys: a real WebAuthn ceremony, end to end, against a booted server.
 *
 * WHY A LIVE GATE. Every property that makes a passkey worth having is a
 * property of the VERIFICATION, and verification is exactly what a source-read
 * cannot check. So this boots the real server and drives complete ceremonies
 * with a software authenticator built here from node crypto: a P-256 key pair,
 * a COSE public key, an authenticatorData buffer with the RP-ID hash and flags,
 * and a real ECDSA signature over authData ‖ SHA-256(clientDataJSON).
 *
 * WHAT IS PINNED, and how each one could have been got wrong:
 *
 *   1. A correct registration and a correct login both succeed, and the login
 *      is passwordless — the request carries no e-mail, no username, nothing but
 *      the assertion. (If this is the only thing that passed, the feature works
 *      and nothing below is protecting it.)
 *   2. The RELYING-PARTY ID comes from configuration, not from the request. A
 *      ceremony signed for an attacker-chosen rpId is refused even though the
 *      signature itself is valid — this is the phishing resistance.
 *   3. The ORIGIN in clientDataJSON must match. Same signature, wrong origin,
 *      refused.
 *   4. The CHALLENGE is single-use: replaying a whole assertion that just
 *      succeeded is refused, and so is one signed over a challenge the server
 *      never issued.
 *   5. USER VERIFICATION is required: an assertion with UP but not UV — a key
 *      that was merely present, with no PIN or biometric behind it — is refused,
 *      because a passwordless login has no second factor behind it.
 *   6. A SIGNATURE COUNTER THAT GOES BACKWARDS is a cloned authenticator and is
 *      refused; a counter that stays 0 is NOT (platform authenticators always
 *      report 0, and treating that as a clone would lock out Touch ID).
 *   7. A DEACTIVATED user cannot log in with a valid passkey.
 *   8. Credentials are per-account: one user cannot list or delete another's,
 *      and one credential id cannot be registered twice.
 *   9. Login refusals are INDISTINGUISHABLE — unknown credential, bad signature
 *      and deactivated account give the same status and the same body, so an
 *      unauthenticated caller learns nothing about who has an account.
 *
 * RED-PROOF: in server/passkeys.ts make resolvePasskeyRp return the request's
 * host unconditionally (drop the WEBAUTHN_RP_ID / PUBLIC_BASE_URL branches) and
 * case 2 goes red. Delete the `delete session.webauthn` in takeChallenge and
 * case 4's replay goes red. Change `requireUserVerification` to false and case 5
 * goes red. Drop the `stale` check and case 6 goes red.
 *
 * #StumpIndustriesLLC;)
 */
import { spawn, type ChildProcess } from "child_process";
import { createHash, createSign, generateKeyPairSync, randomBytes, createPrivateKey, createPublicKey } from "node:crypto";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { freePort } from "./_free-port";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) { console.error("passkey-login: DATABASE_URL is not set."); process.exit(1); }

const RUN = randomBytes(4).toString("hex");
const PORT = await freePort();
const BASE = `http://127.0.0.1:${PORT}`;
const RP_ID = "127.0.0.1";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

let child: ChildProcess | null = null;
const srvLog: string[] = [];
function cleanup() { try { if (child?.pid) process.kill(-child.pid, "SIGKILL"); } catch { /* gone */ } }

interface Reply { status: number; setCookie: string; body: string; json: any }
async function http(method: string, path: string, opts: { cookie?: string; json?: unknown } = {}): Promise<Reply> {
  const headers: Record<string, string> = {};
  let body: string | undefined;
  if (opts.cookie) headers.cookie = opts.cookie;
  if (opts.json !== undefined) { headers["content-type"] = "application/json"; body = JSON.stringify(opts.json); }
  const res = await fetch(`${BASE}${path}`, { method, headers, body, redirect: "manual" });
  const text = await res.text();
  let json: any = null; try { json = JSON.parse(text); } catch { /* not json */ }
  const setCookie = (res.headers.getSetCookie?.() ?? []).map((c) => c.split(";")[0]).join("; ");
  return { status: res.status, setCookie, body: text, json };
}
const cookieOf = (r: Reply, fallback = "") => r.setCookie || fallback;

// ── A software authenticator ────────────────────────────────────────────────
const b64u = (b: Buffer | Uint8Array) => Buffer.from(b).toString("base64url");

/** COSE_Key for an EC2 P-256 public key (alg -7), as an authenticator emits it. */
function coseP256(pubDer: Buffer): Buffer {
  const jwk = createPublicKey({ key: pubDer, format: "der", type: "spki" }).export({ format: "jwk" }) as any;
  const x = Buffer.from(jwk.x, "base64url"), y = Buffer.from(jwk.y, "base64url");
  // CBOR map(5): 1:2 (kty EC2), 3:-7 (ES256), -1:1 (crv P-256), -2:x, -3:y
  return Buffer.concat([
    Buffer.from([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]), x,
    Buffer.from([0x22, 0x58, 0x20]), y,
  ]);
}

function authData(rpId: string, flags: number, counter: number, extra?: Buffer): Buffer {
  const head = Buffer.concat([
    createHash("sha256").update(rpId).digest(),
    Buffer.from([flags]),
    (() => { const b = Buffer.alloc(4); b.writeUInt32BE(counter >>> 0); return b; })(),
  ]);
  return extra ? Buffer.concat([head, extra]) : head;
}

const FLAG_UP = 0x01, FLAG_UV = 0x04, FLAG_AT = 0x40;

class SoftAuthenticator {
  readonly credentialId = randomBytes(32);
  private readonly priv: string;
  private readonly pubDer: Buffer;
  counter = 0;
  constructor() {
    const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
    this.priv = privateKey.export({ format: "pem", type: "pkcs8" }) as string;
    this.pubDer = publicKey.export({ format: "der", type: "spki" }) as Buffer;
  }
  /** attestationObject with fmt "none", carrying the attested credential data. */
  private attestationObject(rpId: string, flags: number): Buffer {
    const aaguid = Buffer.alloc(16);
    const idLen = Buffer.alloc(2); idLen.writeUInt16BE(this.credentialId.length);
    const attested = Buffer.concat([aaguid, idLen, this.credentialId, coseP256(this.pubDer)]);
    const ad = authData(rpId, flags | FLAG_AT, this.counter, attested);
    // CBOR map(3): "fmt":"none", "attStmt":{}, "authData":<bytes>
    const len = Buffer.alloc(4); len.writeUInt32BE(ad.length);
    return Buffer.concat([
      Buffer.from("a363666d74646e6f6e656761747453746d74a068617574684461746159", "hex"),
      (() => { const b = Buffer.alloc(2); b.writeUInt16BE(ad.length); return b; })(),
      ad,
    ]);
  }
  register(challenge: string, origin: string, rpId: string, flags = FLAG_UP | FLAG_UV) {
    const clientDataJSON = Buffer.from(JSON.stringify({ type: "webauthn.create", challenge, origin, crossOrigin: false }));
    return {
      id: b64u(this.credentialId), rawId: b64u(this.credentialId), type: "public-key",
      clientExtensionResults: {}, authenticatorAttachment: "platform",
      response: {
        clientDataJSON: b64u(clientDataJSON),
        attestationObject: b64u(this.attestationObject(rpId, flags)),
        transports: ["internal"],
      },
    };
  }
  assert(challenge: string, origin: string, rpId: string, opts: { flags?: number; counter?: number } = {}) {
    const flags = opts.flags ?? (FLAG_UP | FLAG_UV);
    const counter = opts.counter ?? ++this.counter;
    const ad = authData(rpId, flags, counter);
    const clientDataJSON = Buffer.from(JSON.stringify({ type: "webauthn.get", challenge, origin, crossOrigin: false }));
    const signature = createSign("SHA256")
      .update(Buffer.concat([ad, createHash("sha256").update(clientDataJSON).digest()]))
      .sign(createPrivateKey(this.priv));
    return {
      id: b64u(this.credentialId), rawId: b64u(this.credentialId), type: "public-key",
      clientExtensionResults: {}, authenticatorAttachment: "platform",
      response: {
        clientDataJSON: b64u(clientDataJSON), authenticatorData: b64u(ad),
        signature: b64u(signature), userHandle: null,
      },
    };
  }
}

const EMAIL_A = `passkey-a-${RUN}@example.test`;
const EMAIL_B = `passkey-b-${RUN}@example.test`;
const PASSWORD = "PasskeyGateP@ssw0rd!23";

async function main() {
  const client = new pg.Client({ connectionString: DATABASE_URL });
  await client.connect();

  console.log("\n── boot ──");
  child = spawn(process.execPath, ["--import", "tsx", join(root, "server", "index.ts")], {
    cwd: root,
    env: {
      ...process.env,
      DATABASE_URL, PORT: String(PORT), NODE_ENV: "development",
      FIELD_ENCRYPTION_KEY: process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64),
      SESSION_SECRET: "test-session-secret-at-least-32-chars-long",
      SYSLOG_ENABLED: "false", EXSIEM_OFFLINE: "true",
      PUBLIC_BASE_URL: BASE,
      WEBAUTHN_RP_ID: RP_ID,
    },
    stdio: ["ignore", "pipe", "pipe"], detached: true,
  });
  child.stdout?.on("data", (b) => { srvLog.push(String(b)); if (process.env.BOOT_VERBOSE) process.stdout.write(`[srv] ${b}`); });
  child.stderr?.on("data", (b) => { srvLog.push(String(b)); if (process.env.BOOT_VERBOSE) process.stdout.write(`[srv] ${b}`); });
  let healthy = false;
  for (let i = 0; i < 180; i++) {
    try { if ((await fetch(`${BASE}/api/health`)).ok) { healthy = true; break; } } catch { /* not up */ }
    await new Promise((r) => setTimeout(r, 1000));
  }
  ok(healthy, "the server boots and serves /api/health");
  if (!healthy) { console.log(srvLog.slice(-40).join("")); cleanup(); await client.end(); process.exit(1); }

  ok((await client.query("SELECT to_regclass('webauthn_credentials') t")).rows[0].t,
    "webauthn_credentials exists after boot (schema / boot DDL)");

  console.log("\n=== 0. what this install is configured for ===");
  const sup = await http("GET", "/api/auth/passkeys/support");
  ok(sup.json?.rpId === RP_ID && sup.json?.rpIdSource === "WEBAUTHN_RP_ID",
    `the relying-party id is read from configuration, not the request (${sup.json?.rpId} via ${sup.json?.rpIdSource})`);

  // ── Two accounts ──
  // Seeded directly: /api/auth/register is refused once an install has its
  // first admin, and an install that HAS booted is the realistic one to test
  // against. EULA accepted and login_attempts cleared so the password login
  // below is not answering some other gate's question.
  const bcrypt = (await import("bcrypt")).default;
  const pwHash = await bcrypt.hash(PASSWORD, 10);
  const tenantRow = await client.query("SELECT id FROM tenants ORDER BY created_at NULLS LAST LIMIT 1");
  const tenantId = tenantRow.rows[0]?.id ?? null;
  const seed = async (email: string) => {
    await client.query(
      `INSERT INTO users (email, first_name, last_name, password_hash, role, tenant_id, is_active, login_attempts, locked_until, eula_accepted_at, eula_version)
       VALUES ($1,'Passkey','Gate',$2,'analyst',$3,true,0,NULL,now(),'2.0')
       ON CONFLICT ON CONSTRAINT users_email_unique DO UPDATE
         SET password_hash = EXCLUDED.password_hash, is_active = true, login_attempts = 0, locked_until = NULL`,
      [email, pwHash, tenantId]);
    const l = await http("POST", "/api/auth/login", { json: { email, password: PASSWORD } });
    return { cookie: cookieOf(l), status: l.status, body: l.body };
  };
  const sA = await seed(EMAIL_A);
  const sB = await seed(EMAIL_B);
  let cookieA = sA.cookie;
  const cookieB = sB.cookie;
  ok(sA.status === 200 && sB.status === 200 && !!cookieA && !!cookieB,
    `two accounts exist and are signed in for the registration half (A ${sA.status} ${sA.body.slice(0, 80)}, B ${sB.status})`);
  if (!cookieA || !cookieB) { console.log(srvLog.slice(-25).join("")); cleanup(); await client.end(); process.exit(1); }

  const auth = new SoftAuthenticator();

  console.log("\n=== 1. registration, then a passwordless login ===");
  const regOpts = await http("POST", "/api/auth/passkeys/register/options", { cookie: cookieA, json: {} });
  ok(regOpts.status === 200 && typeof regOpts.json?.challenge === "string", `registration options are issued (${regOpts.status})`);
  ok(regOpts.json?.authenticatorSelection?.userVerification === "required" && regOpts.json?.authenticatorSelection?.residentKey === "required",
    "…asking for a DISCOVERABLE credential with user verification — no username at login, and a PIN or biometric behind it");
  cookieA = regOpts.setCookie || cookieA;

  const regResp = auth.register(regOpts.json.challenge, BASE, RP_ID);
  const regVer = await http("POST", "/api/auth/passkeys/register/verify", { cookie: cookieA, json: { credential: regResp, name: `Gate key ${RUN}` } });
  ok(regVer.status === 201 && regVer.json?.verified === true, `the registration verifies (${regVer.status} ${regVer.body.slice(0, 120)})`);
  const stored = await client.query("SELECT * FROM webauthn_credentials WHERE credential_id = $1", [b64u(auth.credentialId)]);
  ok(stored.rowCount === 1, "…and the credential is stored");
  ok(!stored.rows[0]?.public_key?.includes("PRIVATE"), "…as a PUBLIC key only — this table cannot authenticate anybody on its own");

  const loginOpts = await http("POST", "/api/auth/passkeys/login/options", { json: {} });
  ok(loginOpts.status === 200 && typeof loginOpts.json?.challenge === "string", "login options are issued to an UNAUTHENTICATED caller");
  ok(!loginOpts.json?.allowCredentials || loginOpts.json.allowCredentials.length === 0,
    "…with no allowCredentials list — a per-e-mail list would say which addresses have accounts and how many keys each has");
  const loginCookie = cookieOf(loginOpts);
  const goodAssertion = auth.assert(loginOpts.json.challenge, BASE, RP_ID);
  const loginVer = await http("POST", "/api/auth/passkeys/login/verify", { cookie: loginCookie, json: { credential: goodAssertion } });
  ok(loginVer.status === 200 && loginVer.json?.verified === true,
    `a passwordless login succeeds — the request carried no e-mail and no password (${loginVer.status} ${loginVer.body.slice(0, 140)})`);
  ok(loginVer.json?.user?.email === EMAIL_A, "…and resolves the right account from the credential id alone");
  const sessionCookie = cookieOf(loginVer, loginCookie);
  ok(sessionCookie !== loginCookie, "…on a REGENERATED session (fixation: the pre-login cookie is not the post-login one)");
  const me = await http("GET", "/api/auth/user", { cookie: sessionCookie });
  ok(me.status === 200 && me.json?.email === EMAIL_A, "…and that session is really signed in");

  console.log("\n=== 2. a signature for a DIFFERENT relying-party id is refused ===");
  const o2 = await http("POST", "/api/auth/passkeys/login/options", { json: {} });
  const evilRp = auth.assert(o2.json.challenge, "https://evil.example", "evil.example");
  const r2 = await http("POST", "/api/auth/passkeys/login/verify", { cookie: cookieOf(o2), json: { credential: evilRp } });
  ok(r2.status === 401, `an assertion signed for evil.example is refused (${r2.status}) — this is the phishing resistance, and it holds because the rpId comes from configuration`);

  console.log("\n=== 3. a signature with the wrong ORIGIN is refused ===");
  const o3 = await http("POST", "/api/auth/passkeys/login/options", { json: {} });
  const wrongOrigin = auth.assert(o3.json.challenge, "https://phish.example", RP_ID);
  const r3 = await http("POST", "/api/auth/passkeys/login/verify", { cookie: cookieOf(o3), json: { credential: wrongOrigin } });
  ok(r3.status === 401, `the right rpId with the wrong origin in clientDataJSON is refused (${r3.status})`);

  console.log("\n=== 4. the challenge is single-use, and is consumed even by a FAILED attempt ===");
  const replay = await http("POST", "/api/auth/passkeys/login/verify", { cookie: loginCookie, json: { credential: goodAssertion } });
  ok(replay.status !== 200, `replaying the assertion that just succeeded is refused (${replay.status})`);
  const o4b = await http("POST", "/api/auth/passkeys/login/verify", {
    json: { credential: auth.assert(b64u(randomBytes(32)), BASE, RP_ID) } });
  ok(o4b.status !== 200, `an assertion over a challenge the server never issued is refused (${o4b.status})`);

  // The load-bearing one. A successful login regenerates the session, so
  // "replay after success" cannot distinguish a consumed challenge from a
  // discarded session — it is the FAILED attempt that has to consume it, or a
  // challenge could be ground against until something verifies. So: burn the
  // challenge on a wrong-origin attempt, then present a PERFECTLY GOOD
  // assertion over that same challenge on the same session. Its counter is
  // strictly increasing, so the clone check cannot be what refuses it; only a
  // consumed challenge can be.
  const o4 = await http("POST", "/api/auth/passkeys/login/options", { json: {} });
  const c4 = cookieOf(o4), chal4 = o4.json.challenge;
  const burn = await http("POST", "/api/auth/passkeys/login/verify", {
    cookie: c4, json: { credential: auth.assert(chal4, "https://phish.example", RP_ID) } });
  ok(burn.status === 401, `a failed attempt over challenge C is refused (${burn.status})`);
  const afterBurn = await http("POST", "/api/auth/passkeys/login/verify", {
    cookie: c4, json: { credential: auth.assert(chal4, BASE, RP_ID) } });
  ok(afterBurn.status !== 200,
    `…and a VALID assertion over that same challenge is then refused too (${afterBurn.status}) — the challenge is consumed by the attempt, not by its success`);

  console.log("\n=== 5. user verification is required ===");
  const o5 = await http("POST", "/api/auth/passkeys/login/options", { json: {} });
  const upOnly = auth.assert(o5.json.challenge, BASE, RP_ID, { flags: FLAG_UP });
  const r5 = await http("POST", "/api/auth/passkeys/login/verify", { cookie: cookieOf(o5), json: { credential: upOnly } });
  ok(r5.status === 401, `a present-but-unverified key (UP without UV) is refused (${r5.status}) — a passwordless login has no second factor behind it`);

  console.log("\n=== 6. a counter that goes backwards is a cloned authenticator ===");
  const before = await client.query("SELECT counter FROM webauthn_credentials WHERE credential_id = $1", [b64u(auth.credentialId)]);
  ok(Number(before.rows[0].counter) > 0, `the stored counter advanced with use (${before.rows[0].counter})`);
  const o6 = await http("POST", "/api/auth/passkeys/login/options", { json: {} });
  const cloned = auth.assert(o6.json.challenge, BASE, RP_ID, { counter: 1 });
  const r6 = await http("POST", "/api/auth/passkeys/login/verify", { cookie: cookieOf(o6), json: { credential: cloned } });
  ok(r6.status === 401, `an assertion whose counter went BACKWARDS is refused (${r6.status})`);
  // The audit write is deliberately fire-and-forget — a refusal must not wait on
  // it — so poll rather than race the response.
  // Scoped to THIS run's user, or a row left by an earlier run would satisfy it
  // — which it did, and quietly made the whole clone-detection case unfalsifiable.
  const userAId = (await client.query("SELECT id FROM users WHERE email = $1", [EMAIL_A])).rows[0]?.id;
  let clonedAudit = 0;
  for (let i = 0; i < 30 && clonedAudit === 0; i++) {
    const q = await client.query(
      `SELECT 1 FROM security_audit_events
        WHERE event_type = 'signature_counter_regression' AND user_id = $1 LIMIT 1`, [userAId]);
    clonedAudit = q.rowCount ?? 0;
    if (!clonedAudit) await new Promise((r) => setTimeout(r, 200));
  }
  ok(clonedAudit > 0, "…and it is audited as a counter regression, not as an ordinary bad login — auditLog() strips caller details, so an analyst searching for it would find only a generic login_failure");

  // A platform authenticator that always reports 0 must NOT be read as a clone.
  const zeroAuth = new SoftAuthenticator();
  const zRegOpts = await http("POST", "/api/auth/passkeys/register/options", { cookie: cookieB, json: {} });
  const zCookieB = zRegOpts.setCookie || cookieB;
  await http("POST", "/api/auth/passkeys/register/verify", {
    cookie: zCookieB, json: { credential: zeroAuth.register(zRegOpts.json.challenge, BASE, RP_ID), name: "Always-zero key" } });
  const z1 = await http("POST", "/api/auth/passkeys/login/options", { json: {} });
  const zr1 = await http("POST", "/api/auth/passkeys/login/verify", {
    cookie: cookieOf(z1), json: { credential: zeroAuth.assert(z1.json.challenge, BASE, RP_ID, { counter: 0 }) } });
  ok(zr1.status === 200, `a counter that stays 0 logs in (${zr1.status})`);
  const z2 = await http("POST", "/api/auth/passkeys/login/options", { json: {} });
  const zr2 = await http("POST", "/api/auth/passkeys/login/verify", {
    cookie: cookieOf(z2), json: { credential: zeroAuth.assert(z2.json.challenge, BASE, RP_ID, { counter: 0 }) } });
  ok(zr2.status === 200, "…and does so AGAIN — Touch ID, Windows Hello and iCloud Keychain always report 0, and reading that as a clone would lock them out");

  console.log("\n=== 7. a deactivated account cannot log in with a valid passkey ===");
  await client.query("UPDATE users SET is_active = false WHERE email = $1", [EMAIL_A]);
  const o7 = await http("POST", "/api/auth/passkeys/login/options", { json: {} });
  const r7 = await http("POST", "/api/auth/passkeys/login/verify", {
    cookie: cookieOf(o7), json: { credential: auth.assert(o7.json.challenge, BASE, RP_ID) } });
  ok(r7.status === 401, `a cryptographically perfect assertion for a deactivated account is refused (${r7.status})`);
  await client.query("UPDATE users SET is_active = true WHERE email = $1", [EMAIL_A]);

  console.log("\n=== 8. credentials belong to one account ===");
  const listB = await http("GET", "/api/auth/passkeys", { cookie: zCookieB });
  const idsB = (listB.json ?? []).map((c: any) => c.id);
  ok(listB.status === 200 && idsB.length === 1, `B lists only its OWN key (${idsB.length})`);
  const rowA = await client.query("SELECT id FROM webauthn_credentials WHERE credential_id = $1", [b64u(auth.credentialId)]);
  const delCross = await http("DELETE", `/api/auth/passkeys/${rowA.rows[0].id}`, { cookie: zCookieB });
  ok(delCross.status === 404, `B cannot delete A's key — 404, the same answer as a key that does not exist (${delCross.status})`);
  ok((await client.query("SELECT 1 FROM webauthn_credentials WHERE id = $1", [rowA.rows[0].id])).rowCount === 1,
    "…and A's key is still there");
  const dupOpts = await http("POST", "/api/auth/passkeys/register/options", { cookie: zCookieB, json: {} });
  const dup = await http("POST", "/api/auth/passkeys/register/verify", {
    cookie: dupOpts.setCookie || zCookieB, json: { credential: auth.register(dupOpts.json.challenge, BASE, RP_ID) } });
  ok(dup.status === 409 || dup.status === 400,
    `the same credential id cannot be registered to a second account (${dup.status}) — a discoverable login resolves BY credential id, so two owners would be ambiguous`);

  console.log("\n=== 9. every login refusal looks the same ===");
  const shapes = new Set([r2.status + r2.body, r3.status + r3.body, r5.status + r5.body, r7.status + r7.body]);
  ok(shapes.size === 1,
    `wrong-rpId, wrong-origin, unverified and deactivated all answer identically — an unauthenticated caller learns nothing (${shapes.size} distinct shape(s))`);

  console.log("\n=== 10. removing a passkey ===");
  const delOwn = await http("DELETE", `/api/auth/passkeys/${rowA.rows[0].id}`, { cookie: sessionCookie });
  ok(delOwn.status === 200, `a user removes their own key (${delOwn.status})`);
  const o10 = await http("POST", "/api/auth/passkeys/login/options", { json: {} });
  const r10 = await http("POST", "/api/auth/passkeys/login/verify", {
    cookie: cookieOf(o10), json: { credential: auth.assert(o10.json.challenge, BASE, RP_ID) } });
  ok(r10.status === 401, `…and it no longer logs in (${r10.status})`);

  console.log("\n=== 11. the feature reaches the front door and the reference ===");
  const { readFileSync } = await import("node:fs");
  const read = (f: string) => readFileSync(join(root, f), "utf8");
  const readme = read("README.md"), envx = read(".env.example"), cfg = read("docs/CONFIGURATION.md");
  const guide = read("docs/AUTHENTICATION_GUIDE.md"), ci = read(".github/workflows/ci.yml");
  ok(/passkey/i.test(readme), "README names passkeys — a user-visible login method belongs on the front door");
  ok(/WEBAUTHN_RP_ID/.test(envx) && /WEBAUTHN_RP_ID/.test(cfg),
    "WEBAUTHN_RP_ID is in .env.example AND has an entry in docs/CONFIGURATION.md");
  ok(/WEBAUTHN_RP_ID/.test(readme) || /WEBAUTHN_RP_ID/.test(guide),
    "…and an install document says to pin it BEFORE registering a passkey — a credential does not travel to a new rpId");
  ok(/### \d\. Passkeys \(WebAuthn\)/.test(guide), "the authentication guide documents the setup and the rules");
  ok(/passkey-login\.test\.ts/.test(ci), "this gate runs in CI");
  ok(/@simplewebauthn\/server/.test(read("package.json")),
    "verification is done by a maintained library, not by hand-rolled COSE and ECDSA in a security product");

  await client.query("DELETE FROM security_audit_events WHERE event_type = 'signature_counter_regression' AND user_id IN (SELECT id FROM users WHERE email IN ($1,$2))", [EMAIL_A, EMAIL_B]).catch(() => {});
  await client.query("DELETE FROM users WHERE email IN ($1,$2)", [EMAIL_A, EMAIL_B]).catch(() => {});
  await client.end();
}

main()
  .then(() => {
    cleanup();
    console.log(`\n${"═".repeat(51)}`);
    console.log(`  Passkey login gate: ${passed} passed, ${failed} failed`);
    console.log(`${"═".repeat(51)}`);
    if (failed) { console.log("\nFailures:"); for (const f of fails) console.log(`  - ${f}`); }
    console.log(failed
      ? "\n❌ A passkey ceremony can be completed that should not be."
      : "\n✅ A passkey logs in only for the configured origin, once per challenge, with a verified user and a counter that never went backwards.");
    process.exit(failed ? 1 : 0);
  })
  .catch((e) => {
    console.error(e);
    console.log(srvLog.slice(-30).join(""));
    cleanup();
    process.exit(1);
  });
