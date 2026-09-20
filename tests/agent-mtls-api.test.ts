/**
 * Certificate-pinned agent auth (mTLS) — server-side tests.
 *
 * Covers the server half without a live DB or full Express app: the pure
 * fingerprint helpers + verdict logic from server/agentMtls.ts (normalize,
 * validate, PEM→fingerprint, priority of peer-cert vs trusted-proxy header, the
 * evaluate-pin matrix), the RBAC gate the admin enroll/unpin routes use, and the
 * enroll/unpin storage lifecycle against MemStorage. The `authenticateAgent`
 * behavior matrix (Bearer-only unaffected; mtls agent needs a matching
 * fingerprint) is exercised by composing clientCertFingerprint() with
 * evaluateAgentCertPin() over mock req objects — the exact composition the route
 * helper performs.
 */

process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";

let passed = 0;
let failed = 0;
const failures: string[] = [];
function assert(cond: boolean, name: string) {
  if (cond) { passed++; process.stdout.write(`  ✅ ${name}\n`); }
  else { failed++; failures.push(name); process.stdout.write(`  ❌ ${name}\n`); }
}
function section(n: string) { console.log(`\n── ${n} ──`); }

// A real self-signed cert fixture (openssl req -x509 -newkey rsa:2048 -nodes).
const FIXTURE_PEM = `-----BEGIN CERTIFICATE-----
MIIDDTCCAfWgAwIBAgIUUf+2FS74sUJxPq7IB4eShXLyfUIwDQYJKoZIhvcNAQEL
BQAwFjEUMBIGA1UEAwwLZXhzaWVtLXRlc3QwHhcNMjYwNzAzMDQ1NjUzWhcNMzYw
NjMwMDQ1NjUzWjAWMRQwEgYDVQQDDAtleHNpZW0tdGVzdDCCASIwDQYJKoZIhvcN
AQEBBQADggEPADCCAQoCggEBANhjNGih2ad4Jx2rTbjzo9xbu9FgtCeBBEmY1Itj
SKEq66GPdtBnzMnPkKHfQNXnIdyq1q/mb4XpwFyJUjPOxcKCnBehApVltnKQSObI
PclDLEI5ig1uIkBXvVkdAqiu/58TnOpTxcXm9F59ARmpcqZK8zzEHuronkpCspQl
Y3u8C7xBEMwHYr+NnylQ+ti06Fi3Uw4XS1jKiH4cS0RlXcf8wlwuwC3zLBG3hcOm
r6X/AEMGp9qohhFgwxUXwiSPJ/HeZ64cs+bAsH8xSYpX2QZmoZGut+/XIdMR+bld
ADRyoGkc88Rfy41Ktnn2eK/dbf6fFjNLTb8uIBD+BF0Iu48CAwEAAaNTMFEwHQYD
VR0OBBYEFPVyL2rxJUbpHQ5qPG2AODFTGGkHMB8GA1UdIwQYMBaAFPVyL2rxJUbp
HQ5qPG2AODFTGGkHMA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEB
AFQAnUMjzxlc69AHO+MHHzcFBx7TLqUS9uOClWemr5p1S9D2eHIZcvEETDG8ecXl
m8DOIHuKFASmFE3DwHii65YTCBKapK8LCes22N3XE8MpGx1ghls+UvvgwPqRX9fF
t46P7S+CGr40kvtB3u4pKX0BB09tWeyk9WMJU9ICzE1MA7bezjAdA4W0dlUf4Nhs
vkyPEhkkNgCisfoLfI5ip+1RRl41Ps27KWLEKAESZBzPAvzIEIKKhu/5Cb+v+Mkh
U4Dbx8v6I4b2i4d6I9wQK6u8MnMt/Ea4zQ2JbsX5MmIbRAM6tCCvZWdTcy4uwO2c
ov5AnbTYPru2Bh8Cmi0FjKk=
-----END CERTIFICATE-----`;
// Colon-separated uppercase (Node/openssl form) and its canonical normalization.
const FIXTURE_FP_COLON = "DA:B2:44:B7:DC:19:A1:E9:C6:AE:FF:A9:BC:D3:5F:BA:79:89:66:18:C4:11:08:F6:7D:01:56:E5:6B:12:D8:24";
const FIXTURE_FP = "DAB244B7DC19A1E9C6AEFFA9BCD35FBA79896618C41108F67D0156E56B12D824";

// Mock a peer-cert-bearing (authorized-TLS) request.
function mockPeerReq(fingerprint256: string | null, authorized = true): any {
  return {
    headers: {},
    socket: {
      authorized,
      getPeerCertificate: () => (fingerprint256 ? { fingerprint256 } : {}),
    },
  };
}
// Mock a request that only carries proxy headers (no TLS peer cert).
function mockHeaderReq(headers: Record<string, string>): any {
  return { headers, socket: { authorized: false } };
}

async function main() {
  const {
    normalizeFingerprint,
    isValidSha256Fingerprint,
    fingerprintFromPem,
    fingerprintsMatch,
    clientCertFingerprint,
    evaluateAgentCertPin,
    trustedProxyHeaderEnabled,
  } = await import("../server/agentMtls");
  const { requireContentDev, requireAdmin } = await import("../server/rbac");
  const { MemStorage } = await import("../server/storage");

  // ── normalizeFingerprint ────────────────────────────────────────────────────
  section("normalizeFingerprint (colons / case / labels)");
  assert(normalizeFingerprint(FIXTURE_FP_COLON) === FIXTURE_FP, "strips colons, uppercases");
  assert(normalizeFingerprint(FIXTURE_FP.toLowerCase()) === FIXTURE_FP, "lowercase run → uppercase");
  assert(normalizeFingerprint("sha256:" + FIXTURE_FP_COLON) === FIXTURE_FP, "strips a 'sha256:' label");
  assert(normalizeFingerprint("SHA256 Fingerprint=" + FIXTURE_FP_COLON) === FIXTURE_FP, "strips openssl label form");
  assert(normalizeFingerprint(null) === "" && normalizeFingerprint(123 as any) === "", "non-strings → empty");

  section("isValidSha256Fingerprint");
  assert(isValidSha256Fingerprint(FIXTURE_FP_COLON) === true, "valid 64-hex (colon form) accepted");
  assert(isValidSha256Fingerprint(FIXTURE_FP.slice(0, 63)) === false, "63 hex chars rejected");
  assert(isValidSha256Fingerprint(FIXTURE_FP + "AB") === false, "66 hex chars rejected");
  assert(isValidSha256Fingerprint("nothex".repeat(11)) === false, "non-hex rejected");

  // ── fingerprintFromPem ──────────────────────────────────────────────────────
  section("fingerprintFromPem");
  assert(fingerprintFromPem(FIXTURE_PEM) === FIXTURE_FP, "computes the fixture cert's SHA-256 fingerprint");
  assert(fingerprintFromPem("not a cert") === "", "garbage PEM → empty");
  assert(fingerprintFromPem(123 as any) === "", "non-string/buffer → empty");

  // ── fingerprintsMatch (constant-time-ish) ───────────────────────────────────
  section("fingerprintsMatch");
  assert(fingerprintsMatch(FIXTURE_FP_COLON, FIXTURE_FP) === true, "same fingerprint, different formatting → match");
  assert(fingerprintsMatch(FIXTURE_FP, FIXTURE_FP.replace(/.$/, "0")) === false, "one-char diff → no match");
  assert(fingerprintsMatch("", FIXTURE_FP) === false, "empty vs value → no match");
  assert(fingerprintsMatch(FIXTURE_FP, FIXTURE_FP.slice(0, 40)) === false, "length mismatch → no match");

  // ── clientCertFingerprint priority ──────────────────────────────────────────
  section("clientCertFingerprint priority + trusted-proxy gate");
  const envOff = { } as NodeJS.ProcessEnv;
  const envOn = { TRUSTED_PROXY_CERT_HEADER: "true" } as NodeJS.ProcessEnv;

  assert(trustedProxyHeaderEnabled(envOff) === false, "header trust OFF by default");
  assert(trustedProxyHeaderEnabled(envOn) === true, "header trust ON when env=true");

  // Peer cert is always trusted (comes from the TLS layer).
  assert(clientCertFingerprint(mockPeerReq(FIXTURE_FP_COLON), envOff) === FIXTURE_FP,
    "authorized peer cert → fingerprint (no env needed)");
  assert(clientCertFingerprint(mockPeerReq(FIXTURE_FP_COLON, false), envOff) === null,
    "UN-authorized socket peer cert ignored");

  // Header only trusted when the env opts in.
  assert(clientCertFingerprint(mockHeaderReq({ "x-ssl-client-fingerprint": FIXTURE_FP_COLON }), envOff) === null,
    "proxy header IGNORED by default (spoof-proof)");
  assert(clientCertFingerprint(mockHeaderReq({ "x-ssl-client-fingerprint": FIXTURE_FP_COLON }), envOn) === FIXTURE_FP,
    "proxy header honored when TRUSTED_PROXY_CERT_HEADER=true");
  assert(clientCertFingerprint(mockHeaderReq({ "x-client-cert-fingerprint": FIXTURE_FP_COLON }), envOn) === FIXTURE_FP,
    "alternate X-Client-Cert-Fingerprint header honored when trusted");

  // Peer cert wins over header when both present.
  const bothReq: any = { headers: { "x-ssl-client-fingerprint": "AB".repeat(32) }, socket: { authorized: true, getPeerCertificate: () => ({ fingerprint256: FIXTURE_FP_COLON }) } };
  assert(clientCertFingerprint(bothReq, envOn) === FIXTURE_FP, "peer cert takes priority over header");
  assert(clientCertFingerprint({ headers: {}, socket: { authorized: false } }, envOn) === null, "no cert, no header → null");

  // ── evaluateAgentCertPin matrix ─────────────────────────────────────────────
  section("evaluateAgentCertPin — authenticateAgent behavior matrix");
  const bearerAgent = { authMethod: "api_key", certificateFingerprint: null };
  const mtlsAgent = { authMethod: "mtls", certificateFingerprint: FIXTURE_FP };

  assert(evaluateAgentCertPin(bearerAgent, null).ok === true, "Bearer-only agent, no cert presented → OK (unaffected)");
  assert(evaluateAgentCertPin(bearerAgent, "AB".repeat(32)).ok === true, "Bearer-only agent, stray cert → still OK");
  assert(evaluateAgentCertPin(mtlsAgent, FIXTURE_FP).ok === true, "mtls agent + matching fingerprint → OK");
  assert(evaluateAgentCertPin(mtlsAgent, FIXTURE_FP_COLON).ok === true, "mtls agent + matching (colon form) → OK");
  const miss = evaluateAgentCertPin(mtlsAgent, null);
  assert(miss.ok === false && (miss as any).reason === "missing", "mtls agent + NO cert → reject (missing)");
  const wrong = evaluateAgentCertPin(mtlsAgent, "CD".repeat(32));
  assert(wrong.ok === false && (wrong as any).reason === "mismatch", "mtls agent + wrong cert → reject (mismatch)");
  // Defensive: authMethod mtls but no pin recorded → treated as not-pinned (OK).
  assert(evaluateAgentCertPin({ authMethod: "mtls", certificateFingerprint: null }, null).ok === true,
    "authMethod mtls but empty pin → OK (nothing to enforce)");
  // REGRESSION: enforcement must key off the PINNED FINGERPRINT, not authMethod.
  // A real DB row can have a pinned fingerprint without authMethod set (the
  // agents table stored the fingerprint reliably but authMethod was added
  // later); a pin alone MUST enforce, or a stolen Bearer key bypasses mTLS.
  const pinnedNoAuthMethod = { certificateFingerprint: FIXTURE_FP } as any;
  assert(evaluateAgentCertPin(pinnedNoAuthMethod, null).ok === false,
    "pinned fingerprint + no authMethod field + NO cert → reject (enforce on pin presence)");
  assert(evaluateAgentCertPin(pinnedNoAuthMethod, FIXTURE_FP).ok === true,
    "pinned fingerprint + no authMethod field + matching cert → OK");
  assert(evaluateAgentCertPin(pinnedNoAuthMethod, "CD".repeat(32)).ok === false,
    "pinned fingerprint + no authMethod field + wrong cert → reject");

  // ── SHA-1 vs SHA-256: the nginx deployment mistake, diagnosed ───────────────
  section("a 40-hex (SHA-1) fingerprint against a SHA-256 pin is diagnosed, not a bare mismatch");
  const { describeCertPinVerdict, SHA1_PRESENTED_DETAIL } = await import("../server/agentMtls");
  // What nginx's $ssl_client_fingerprint emits: SHA-1 — 20 bytes, colon form.
  const SHA1_COLON = Array.from({ length: 20 }, (_, i) => ((i * 13) % 256).toString(16).padStart(2, "0").toUpperCase()).join(":");
  const sha1 = evaluateAgentCertPin(mtlsAgent, SHA1_COLON);
  assert(sha1.ok === false && (sha1 as any).reason === "sha1_presented", "40-hex presented vs 64-hex pin → reason 'sha1_presented' (never ok)");
  assert(/a SHA-1 fingerprint was presented; pins are SHA-256/.test((sha1 as any).detail ?? ""), "…and the detail says which hash was wrong");
  assert(!/\$ssl_client_fingerprint_sha256/.test(SHA1_PRESENTED_DETAIL) && /\$ssl_client_fingerprint is SHA-1/.test(SHA1_PRESENTED_DETAIL),
    "…names nginx's $ssl_client_fingerprint as SHA-1 and does not point at a variable nginx does not have");
  assert(/a SHA-1 fingerprint was presented/.test(describeCertPinVerdict(sha1)) && /does not match/.test(describeCertPinVerdict(sha1)),
    "the HTTP message for that verdict carries the diagnosis");
  assert(describeCertPinVerdict(wrong) === "Client certificate fingerprint does not match the pinned certificate",
    "a 64-hex wrong fingerprint keeps the plain mismatch message (no false diagnosis)");
  assert(describeCertPinVerdict(miss) === "Client certificate required for this agent (mTLS enrolled)", "…and 'missing' keeps its wording");
  const md5ish = evaluateAgentCertPin(mtlsAgent, "AB".repeat(16));
  assert(md5ish.ok === false && (md5ish as any).reason === "mismatch", "a 32-hex value is just a mismatch — only exactly 40 hex is called SHA-1");
  // Composed, as the route does it: nginx forwards its SHA-1 in the trusted header.
  const viaNginx = evaluateAgentCertPin(mtlsAgent, clientCertFingerprint(mockHeaderReq({ "x-ssl-client-fingerprint": SHA1_COLON }), envOn));
  assert(viaNginx.ok === false && (viaNginx as any).reason === "sha1_presented", "an nginx-forwarded $ssl_client_fingerprint header is refused WITH the diagnosis");

  // The instruction itself: nothing this repo owns may tell an operator to
  // forward nginx's SHA-1 variable as the pin header — an nginx deployment
  // configured exactly as documented rejected every mTLS-enrolled agent.
  const { readFileSync } = await import("fs");
  const forwardsSha1 = /proxy_set_header\s+X-SSL-Client-Fingerprint\s+\$ssl_client_fingerprint\b(?!_)/;
  for (const f of ["server/agentMtls.ts", "docs/CONFIGURATION.md", "agent/README.md", ".env.example"]) {
    const src = readFileSync(new URL(`../${f}`, import.meta.url), "utf8");
    assert(!forwardsSha1.test(src), `${f}: does not instruct forwarding $ssl_client_fingerprint (SHA-1) as the pin header`);
    assert(/\$ssl_client_fingerprint\b[^\n]*SHA-1/.test(src), `${f}: says that nginx's $ssl_client_fingerprint is SHA-1`);
  }

  // ── End-to-end composition (what authenticateAgent does) ─────────────────────
  section("Composed: clientCertFingerprint ∘ evaluateAgentCertPin (route helper)");
  const check = (agent: any, req: any, env: NodeJS.ProcessEnv) =>
    evaluateAgentCertPin(agent, clientCertFingerprint(req, env)).ok;
  // (a) Bearer agent, plain request → 200 (ok).
  assert(check(bearerAgent, mockHeaderReq({}), envOff) === true, "(a) Bearer agent, plain req → allowed");
  // (c) mtls agent, request WITHOUT matching header (trusted-header on) → 401.
  assert(check(mtlsAgent, mockHeaderReq({}), envOn) === false, "(c) mtls agent, missing header → denied");
  // (d) mtls agent, WITH matching header (trusted-header on) → 200.
  assert(check(mtlsAgent, mockHeaderReq({ "x-ssl-client-fingerprint": FIXTURE_FP_COLON }), envOn) === true, "(d) mtls agent, matching header → allowed");
  // mtls agent, matching header but env OFF → header ignored → denied.
  assert(check(mtlsAgent, mockHeaderReq({ "x-ssl-client-fingerprint": FIXTURE_FP_COLON }), envOff) === false, "mtls agent, matching header but env OFF → denied (spoof-proof)");
  // mtls agent via peer cert → allowed regardless of env.
  assert(check(mtlsAgent, mockPeerReq(FIXTURE_FP_COLON), envOff) === true, "mtls agent, peer cert match → allowed");

  // ── RBAC gate the admin enroll/unpin routes use ─────────────────────────────
  section("RBAC (admin enroll/unpin uses requireContentDev)");
  const gate = (role: string, mw: any) => {
    let ok = false; let status = 0;
    const req: any = { user: { role }, headers: {} };
    const res: any = { status: (c: number) => { status = c; return res; }, json: () => res };
    mw(req, res, () => { ok = true; });
    return { ok, status };
  };
  assert(gate("admin", requireContentDev).ok === true, "admin passes requireContentDev");
  assert(gate("content_developer", requireContentDev).ok === true, "content_developer passes requireContentDev");
  assert(gate("viewer", requireContentDev).ok === false, "viewer blocked by requireContentDev");
  assert(gate("viewer", requireAdmin).ok === false, "viewer blocked by requireAdmin");

  // ── Storage lifecycle: enroll (pin) / unpin (revert) ─────────────────────────
  section("setAgentCertPin lifecycle (enroll → mtls, unpin → api_key)");
  const storage = new MemStorage();
  const agent = await storage.createAgent({
    tenantId: "t1", name: "cert-agent", type: "exsiem-lightweight", apiKey: "exs_testkey_1",
  } as any);
  const fetched0 = await storage.getAgentById(agent.id);
  assert((fetched0 as any).authMethod === "api_key" || (fetched0 as any).authMethod == null,
    "new agent defaults to Bearer (api_key / unset)");
  assert(!(fetched0 as any).certificateFingerprint, "new agent has no pinned fingerprint");

  const enrolled = await storage.setAgentCertPin(agent.id, FIXTURE_FP, "mtls");
  assert((enrolled as any).authMethod === "mtls", "enroll sets authMethod='mtls'");
  assert((enrolled as any).certificateFingerprint === FIXTURE_FP, "enroll pins the fingerprint");

  // Re-enroll rotates the pin (idempotent).
  const ROT = "AA".repeat(32);
  const rotated = await storage.setAgentCertPin(agent.id, ROT, "mtls");
  assert((rotated as any).certificateFingerprint === ROT, "re-enroll rotates the pin");

  const unpinned = await storage.setAgentCertPin(agent.id, null, "api_key");
  assert((unpinned as any).authMethod === "api_key", "unpin reverts authMethod to 'api_key'");
  assert(!(unpinned as any).certificateFingerprint, "unpin clears the fingerprint");

  // ── Self-enroll TOFU gate (route-level logic replicated) ────────────────────
  section("Self-enroll TOFU gate");
  // The route allows self-enroll when the agent has no pin yet (first-use) OR
  // ALLOW_AGENT_SELF_ENROLL=true. Replicate that predicate.
  const selfEnrollAllowed = (agentRow: any, envAllow: boolean) => {
    const alreadyPinned = agentRow.authMethod === "mtls" && !!agentRow.certificateFingerprint;
    return !alreadyPinned || envAllow;
  };
  assert(selfEnrollAllowed({ authMethod: "api_key", certificateFingerprint: null }, false) === true,
    "TOFU: first-use (no pin) self-enroll allowed even with env off");
  assert(selfEnrollAllowed({ authMethod: "mtls", certificateFingerprint: FIXTURE_FP }, false) === false,
    "already pinned + env off → self re-enroll BLOCKED (403)");
  assert(selfEnrollAllowed({ authMethod: "mtls", certificateFingerprint: FIXTURE_FP }, true) === true,
    "already pinned + ALLOW_AGENT_SELF_ENROLL=true → self re-enroll allowed (rotate)");

  console.log(`\n═══════════════════════════════════════════════════`);
  console.log(`  Agent mTLS API tests: ${passed} passed, ${failed} failed`);
  console.log(`═══════════════════════════════════════════════════`);
  if (failed > 0) { failures.forEach((f) => console.log(`  ❌ ${f}`)); process.exit(1); }
  console.log("\n✅ All agent-mtls API tests passed!");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(2); });
