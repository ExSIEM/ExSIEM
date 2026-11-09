/**
 * Per-tenant SSO drives login (review D3-06 "DB-backed OIDC configs are
 * advertised but not wired to a strategy" and D-06 "SAML email auto-link
 * binds onto any same-tenant passwordless account regardless of role").
 *
 * WHOLLY LIVE. Boots the REAL server (server/index.ts) against the database in
 * DATABASE_URL, with a LOCAL fake identity provider:
 *
 *   SAML — assertions are signed IN THIS TEST with a throwaway RSA key and a
 *          self-signed certificate (openssl), using xml-crypto — the same
 *          library @node-saml verifies with — so the server's signature,
 *          audience, InResponseTo and Destination checks all run for real.
 *   OIDC — a minimal local issuer: discovery document, JWKS with an RSA key
 *          from node:crypto, /authorize that redirects straight back with a
 *          code, /token that returns an id_token signed here.
 *
 * What it proves, against the running server:
 *   1. e-mail-first discovery names the right provider for a configured domain
 *      and answers an unknown domain and a no-SSO domain IDENTICALLY;
 *   2. a login through tenant A's config lands in tenant A with the
 *      ceiling-clamped role, and the (config, NameID) link is persisted;
 *   3. a valid assertion minted for tenant A presented at tenant B's callback
 *      (same IdP certificate, same SP entity id — the shared-IdP case nothing
 *      else separates) is REFUSED, while the very same assertion is accepted at
 *      A's own callback;
 *   4. a replayed assertion is refused;
 *   5. e-mail auto-link above the config's provisionable ceiling, and onto a
 *      superadmin, is refused; within the ceiling it links;
 *   6. a second login binds BY SUBJECT even when the asserted e-mail changed;
 *   7. the legacy /api/auth/saml/callback refuses a stored config's assertion
 *      (it is the env strategy's alone);
 *   8. the env-configured platform SAML still works end to end;
 *   9. OIDC: a stored config completes a real code flow, JIT-provisions into
 *      its tenant at the ceiling, links by `sub`, refuses a replayed callback
 *      and an explicitly-unverified e-mail, and re-binds by `sub` when the
 *      e-mail changes;
 *  10. every per-tenant login recorded a session_audit row (the
 *      max-concurrent-sessions cap keys off it) and a login_events row.
 *
 * Red-proof (see the commit): removing the config-scoped Destination check in
 * samlAuth.ts turns check 3 red (the cross-tenant assertion is accepted).
 *
 * Run:
 *   DATABASE_URL=… npx tsx tests/per-tenant-sso-login.test.ts
 */
import { requireLiveDb } from "./_require-live-db";
if (!requireLiveDb("per-tenant SSO login")) process.exit(0);

import { spawn, execFileSync, type ChildProcess } from "child_process";
import { createServer, type Server } from "http";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { mkdtempSync, readFileSync, rmSync } from "fs";
import { tmpdir } from "os";
import { generateKeyPairSync, randomBytes, randomUUID, sign as cryptoSign } from "crypto";
import { inflateRawSync } from "zlib";
import { createRequire } from "module";
import pg from "pg";
import { freePort } from "./_free-port";

// xml-crypto is what @node-saml/node-saml verifies signatures with, and it is
// only THAT package's dependency: under pnpm's strict layout it is not
// resolvable from the project root, so a top-level import failed at link time
// ("Cannot find package 'xml-crypto'") before requireLiveDb above could even
// say whether the run had a database. Resolving it FROM node-saml gives the
// assertions exactly the xml-crypto the server verifies with — the property
// the header promises — without declaring a dependency the product does not
// have. (A direct devDependency would pin a second copy that could drift.)
const nodeSamlRequire = createRequire(createRequire(import.meta.url).resolve("@node-saml/node-saml"));
const { SignedXml } = nodeSamlRequire("xml-crypto") as { SignedXml: any };

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const DATABASE_URL = process.env.DATABASE_URL!;
const PORT = await freePort();
const IDP_PORT = PORT + 1000;
const BASE = `http://127.0.0.1:${PORT}`;
const ISSUER = `http://127.0.0.1:${IDP_PORT}`;
const RUN = randomBytes(4).toString("hex");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

// ── Throwaway IdP signing key + self-signed certificate (SAML) ──────────────
const workDir = mkdtempSync(join(tmpdir(), "exsiem-sso-gate-"));
execFileSync("openssl", [
  "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", "2",
  "-keyout", join(workDir, "idp.key"), "-out", join(workDir, "idp.crt"),
  "-subj", "/CN=exsiem-gate-idp",
], { stdio: "ignore" });
const IDP_KEY = readFileSync(join(workDir, "idp.key"), "utf8");
const IDP_CERT = readFileSync(join(workDir, "idp.crt"), "utf8");

// ── OIDC issuer key (JWKS) ──────────────────────────────────────────────────
const oidcKeys = generateKeyPairSync("rsa", { modulusLength: 2048 });
// generateKeyPairSync without an `encoding` returns KeyObjects already, and
// createPublicKey() refuses a KeyObject that is already public — export the JWK
// straight off it.
const oidcJwk = { ...(oidcKeys.publicKey.export({ format: "jwk" }) as any), kid: "gate-key", use: "sig", alg: "RS256" };
const OIDC_CLIENT_ID = `gate-client-${RUN}`;
const OIDC_CLIENT_SECRET = `gate-secret-${RUN}-${randomBytes(8).toString("hex")}`;

const b64url = (b: Buffer | string) => Buffer.from(b).toString("base64url");
function signIdToken(claims: Record<string, unknown>): string {
  const header = b64url(JSON.stringify({ alg: "RS256", typ: "JWT", kid: "gate-key" }));
  const body = b64url(JSON.stringify(claims));
  const sig = cryptoSign("sha256", Buffer.from(`${header}.${body}`), oidcKeys.privateKey);
  return `${header}.${body}.${b64url(sig)}`;
}

// The fake issuer hands out whatever identity the test queued for the next
// authorization. It is deliberately permissive (a code may be exchanged more
// than once) so that any replay refusal observed comes from ExSIEM.
let nextIdentity: { sub: string; email: string; email_verified?: boolean; groups?: string[] } = { sub: "nobody", email: "nobody@c.test" };
const issuedCodes = new Map<string, { identity: typeof nextIdentity; nonce?: string }>();
let idp: Server;

function startIdp(): Promise<void> {
  idp = createServer((req, res) => {
    const url = new URL(req.url || "/", ISSUER);
    const json = (status: number, body: unknown) => { res.writeHead(status, { "content-type": "application/json" }); res.end(JSON.stringify(body)); };
    if (url.pathname === "/.well-known/openid-configuration") {
      return json(200, {
        issuer: ISSUER,
        authorization_endpoint: `${ISSUER}/authorize`,
        token_endpoint: `${ISSUER}/token`,
        jwks_uri: `${ISSUER}/jwks`,
        response_types_supported: ["code"],
        subject_types_supported: ["public"],
        id_token_signing_alg_values_supported: ["RS256"],
        code_challenge_methods_supported: ["S256"],
        token_endpoint_auth_methods_supported: ["client_secret_post", "client_secret_basic"],
        scopes_supported: ["openid", "email", "profile"],
      });
    }
    if (url.pathname === "/jwks") return json(200, { keys: [oidcJwk] });
    if (url.pathname === "/authorize") {
      const code = `code-${randomBytes(12).toString("hex")}`;
      issuedCodes.set(code, { identity: { ...nextIdentity }, nonce: url.searchParams.get("nonce") ?? undefined });
      const back = new URL(url.searchParams.get("redirect_uri") || "");
      back.searchParams.set("code", code);
      const state = url.searchParams.get("state");
      if (state) back.searchParams.set("state", state);
      res.writeHead(302, { location: back.href });
      return res.end();
    }
    if (url.pathname === "/token") {
      let raw = "";
      req.on("data", (c) => (raw += c));
      req.on("end", () => {
        const form = new URLSearchParams(raw);
        const code = form.get("code") || "";
        const entry = issuedCodes.get(code);
        // Client authentication: secret must match (client_secret_post or basic).
        const auth = req.headers.authorization || "";
        const basicOk = auth.startsWith("Basic ") && Buffer.from(auth.slice(6), "base64").toString() === `${OIDC_CLIENT_ID}:${OIDC_CLIENT_SECRET}`;
        const postOk = form.get("client_id") === OIDC_CLIENT_ID && form.get("client_secret") === OIDC_CLIENT_SECRET;
        if (!entry || !(basicOk || postOk)) return json(400, { error: "invalid_grant" });
        const now = Math.floor(Date.now() / 1000);
        const claims: Record<string, unknown> = {
          iss: ISSUER, aud: OIDC_CLIENT_ID, sub: entry.identity.sub, iat: now, exp: now + 300,
          email: entry.identity.email, jti: `jti-${randomBytes(8).toString("hex")}`,
          given_name: "Oidc", family_name: "Tester",
        };
        if (entry.identity.email_verified !== undefined) claims.email_verified = entry.identity.email_verified;
        if (entry.identity.groups) claims.groups = entry.identity.groups;
        if (entry.nonce) claims.nonce = entry.nonce;
        return json(200, { access_token: `at-${randomBytes(8).toString("hex")}`, token_type: "Bearer", expires_in: 300, id_token: signIdToken(claims) });
      });
      return;
    }
    res.writeHead(404); res.end();
  });
  return new Promise((resolve) => idp.listen(IDP_PORT, "127.0.0.1", () => resolve()));
}

// ── SAML Response builder (signed here, verified by the server) ─────────────
const esc = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/"/g, "&quot;");
const isoNow = (offsetMs = 0) => new Date(Date.now() + offsetMs).toISOString().replace(/\.\d{3}Z$/, "Z");

function signElement(xml: string, xpath: string, referenceXpath: string): string {
  const sig = new SignedXml({
    privateKey: IDP_KEY,
    publicCert: IDP_CERT,
    signatureAlgorithm: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
    canonicalizationAlgorithm: "http://www.w3.org/2001/10/xml-exc-c14n#",
  });
  sig.addReference({
    xpath,
    transforms: ["http://www.w3.org/2000/09/xmldsig#enveloped-signature", "http://www.w3.org/2001/10/xml-exc-c14n#"],
    digestAlgorithm: "http://www.w3.org/2001/04/xmlenc#sha256",
  });
  sig.computeSignature(xml, { location: { reference: referenceXpath, action: "after" } });
  return sig.getSignedXml();
}

interface SamlOpts {
  destination: string; audience: string; nameId: string; email: string;
  inResponseTo?: string; groups?: string; role?: string; nameIdFormat?: string; idpIssuer?: string;
}
function buildSamlResponse(o: SamlOpts): { b64: string; assertionId: string } {
  const respId = `_r${randomBytes(16).toString("hex")}`;
  const assertionId = `_a${randomBytes(16).toString("hex")}`;
  const inResp = o.inResponseTo ? ` InResponseTo="${esc(o.inResponseTo)}"` : "";
  const idpIssuer = o.idpIssuer ?? "https://gate-idp.example.test/saml";
  const attrs: Record<string, string> = { email: o.email, firstName: "Saml", lastName: "Tester" };
  if (o.groups) attrs.groups = o.groups;
  if (o.role) attrs.role = o.role;
  const attrXml = Object.entries(attrs)
    .map(([k, v]) => `<saml:Attribute Name="${esc(k)}"><saml:AttributeValue>${esc(v)}</saml:AttributeValue></saml:Attribute>`)
    .join("");
  const assertion =
    `<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="${assertionId}" Version="2.0" IssueInstant="${isoNow()}">` +
    `<saml:Issuer>${esc(idpIssuer)}</saml:Issuer>` +
    `<saml:Subject><saml:NameID Format="${esc(o.nameIdFormat ?? "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified")}">${esc(o.nameId)}</saml:NameID>` +
    `<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData NotOnOrAfter="${isoNow(5 * 60_000)}" Recipient="${esc(o.destination)}"${inResp}/></saml:SubjectConfirmation></saml:Subject>` +
    `<saml:Conditions NotBefore="${isoNow(-60_000)}" NotOnOrAfter="${isoNow(5 * 60_000)}"><saml:AudienceRestriction><saml:Audience>${esc(o.audience)}</saml:Audience></saml:AudienceRestriction></saml:Conditions>` +
    `<saml:AuthnStatement AuthnInstant="${isoNow()}" SessionIndex="${assertionId}"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>` +
    `<saml:AttributeStatement>${attrXml}</saml:AttributeStatement>` +
    `</saml:Assertion>`;
  const signedAssertion = signElement(assertion, "//*[local-name(.)='Assertion']", "//*[local-name(.)='Assertion']/*[local-name(.)='Issuer']");
  const response =
    `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="${respId}" Version="2.0" IssueInstant="${isoNow()}" Destination="${esc(o.destination)}"${inResp}>` +
    `<saml:Issuer>${esc(idpIssuer)}</saml:Issuer>` +
    `<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>` +
    signedAssertion +
    `</samlp:Response>`;
  const signedResponse = signElement(response, "//*[local-name(.)='Response']", "//*[local-name(.)='Response']/*[local-name(.)='Issuer']");
  return { b64: Buffer.from(signedResponse).toString("base64"), assertionId };
}

// ── HTTP helpers (manual redirects, explicit cookies) ───────────────────────
interface Reply { status: number; location: string; setCookie: string; body: string; json: any }
async function http(method: string, path: string, opts: { cookie?: string; form?: Record<string, string>; json?: unknown } = {}): Promise<Reply> {
  const headers: Record<string, string> = {};
  let body: string | undefined;
  if (opts.cookie) headers.cookie = opts.cookie;
  if (opts.form) { headers["content-type"] = "application/x-www-form-urlencoded"; body = new URLSearchParams(opts.form).toString(); }
  if (opts.json !== undefined) { headers["content-type"] = "application/json"; body = JSON.stringify(opts.json); }
  const res = await fetch(path.startsWith("http") ? path : `${BASE}${path}`, { method, headers, body, redirect: "manual" });
  const text = await res.text();
  let json: any = null; try { json = JSON.parse(text); } catch { /* not json */ }
  const setCookie = (res.headers.getSetCookie?.() ?? []).map((c) => c.split(";")[0]).join("; ");
  return { status: res.status, location: res.headers.get("location") || "", setCookie, body: text, json };
}
/** Session cookie from a reply — the new cookie when one was set, else the one we sent. */
const cookieOf = (r: Reply, prev = "") => r.setCookie || prev;
async function whoami(cookie: string): Promise<any | null> {
  const r = await http("GET", "/api/auth/user", { cookie });
  return r.status === 200 ? r.json : null;
}
/** Start an SP-initiated SAML login and return the AuthnRequest id + ACS it carried. */
async function startSaml(path: string): Promise<{ cookie: string; requestId: string; acs: string; location: string }> {
  const r = await http("GET", path);
  ok(r.status === 302, `${path} redirects to the IdP (got ${r.status} ${r.body.slice(0, 120)})`);
  const u = new URL(r.location || "http://x/");
  const req = u.searchParams.get("SAMLRequest") || "";
  const xml = req ? inflateRawSync(Buffer.from(req, "base64")).toString("utf8") : "";
  const requestId = /\bID="([^"]+)"/.exec(xml)?.[1] || "";
  const acs = /AssertionConsumerServiceURL="([^"]+)"/.exec(xml)?.[1] || "";
  return { cookie: cookieOf(r), requestId, acs, location: r.location };
}

// ── Boot the real server ────────────────────────────────────────────────────
let child: ChildProcess | null = null;
const srvLog: string[] = [];
function cleanup(): void {
  if (child?.pid) { try { process.kill(-child.pid, "SIGKILL"); } catch { try { child.kill("SIGKILL"); } catch { /* gone */ } } }
  try { idp?.close(); } catch { /* not started */ }
  try { rmSync(workDir, { recursive: true, force: true }); } catch { /* best effort */ }
}
process.on("exit", cleanup);

const TENANT_A = `sso-gate-a-${RUN}`, TENANT_B = `sso-gate-b-${RUN}`, TENANT_C = `sso-gate-c-${RUN}`;
const CFG_A = randomUUID(), CFG_B = randomUUID(), CFG_C = randomUUID();
const DOMAIN_A = `a-${RUN}.test`, DOMAIN_B = `b-${RUN}.test`, DOMAIN_C = `c-${RUN}.test`, DOMAIN_NONE = `nowhere-${RUN}.test`;
const SHARED_SP_ISSUER = `exsiem-sp-shared-${RUN}`;   // A and B deliberately share it
const ENV_SP_ISSUER = `exsiem-sp-env-${RUN}`;

async function main() {
  await startIdp();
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
      SSO_CONFIG_CACHE_TTL_MS: "0",
      EXSIEM_ALLOW_INSECURE_SSO_URLS: "true",          // the fake IdP is plain http
      EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS: "true",   // …on loopback
      // The env-configured platform SAML (the default every existing install keeps).
      SAML_ENABLED: "true", SAML_ENTRY_POINT: `${ISSUER}/saml/sso`, SAML_ISSUER: ENV_SP_ISSUER,
      SAML_CALLBACK_URL: `${BASE}/api/auth/saml/callback`, SAML_CERT: IDP_CERT, SAML_DEFAULT_TENANT_ID: "default",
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

  // ── Fixtures ──────────────────────────────────────────────────────────────
  await http("GET", "/api/auth/sso/providers"); // first touch creates sso_configs
  for (let i = 0; i < 20 && !(await client.query("SELECT to_regclass('sso_configs') t")).rows[0].t; i++) await new Promise((r) => setTimeout(r, 500));
  ok((await client.query("SELECT to_regclass('sso_configs') t")).rows[0].t, "sso_configs exists");
  ok((await client.query("SELECT to_regclass('sso_identity_links') t")).rows[0].t, "sso_identity_links exists after boot (boot DDL / schema)");
  ok((await client.query("SELECT 1 FROM information_schema.columns WHERE table_name='sso_configs' AND column_name='allow_email_auto_link'")).rowCount === 1,
    "sso_configs.allow_email_auto_link exists after boot");

  for (const [id, name] of [[TENANT_A, "Gate Tenant A"], [TENANT_B, "Gate Tenant B"], [TENANT_C, "Gate Tenant C"]]) {
    await client.query("INSERT INTO tenants (id, name, contact_email) VALUES ($1, $2, $3) ON CONFLICT (id) DO NOTHING", [id, name, `${id}@example.test`]);
  }
  const acsA = `${BASE}/api/auth/sso/${CFG_A}/callback`;
  const acsB = `${BASE}/api/auth/sso/${CFG_B}/callback`;
  const insertSaml = (id: string, tenant: string, domain: string, extra: { groupMap?: object; hostHint?: string; allowAutoLink?: boolean }) =>
    client.query(
      `INSERT INTO sso_configs (id, tenant_id, protocol, enabled, display_name, host_hint, entry_point, issuer, idp_cert,
         want_assertions_signed, attribute_mapping, allowed_email_domains, jit_provisioning, default_role, group_to_role_map, allow_email_auto_link)
       VALUES ($1, $2, 'saml', true, $3, $4, $5, $6, $7, true, '{"email":"email","groups":"groups"}'::jsonb, $8::jsonb, true, 'viewer', $9::jsonb, $10)`,
      [id, tenant, `Gate SAML ${tenant}`, extra.hostHint ?? null, `${ISSUER}/saml/sso`, SHARED_SP_ISSUER, IDP_CERT,
        JSON.stringify([domain]), JSON.stringify(extra.groupMap ?? {}), extra.allowAutoLink ?? true],
    );
  await insertSaml(CFG_A, TENANT_A, DOMAIN_A, { groupMap: { "siem-admins": "admin" }, hostHint: `a-${RUN}.sso.test` });
  await insertSaml(CFG_B, TENANT_B, DOMAIN_B, {});
  await client.query(
    `INSERT INTO sso_configs (id, tenant_id, protocol, enabled, display_name, issuer_url, client_id, client_secret, scopes,
       allowed_email_domains, jit_provisioning, default_role, group_to_role_map, allow_email_auto_link)
     VALUES ($1, $2, 'oidc', true, $3, $4, $5, $6, '["openid","email","profile"]'::jsonb, $7::jsonb, true, 'analyst', '{}'::jsonb, true)`,
    [CFG_C, TENANT_C, "Gate OIDC C", ISSUER, OIDC_CLIENT_ID, OIDC_CLIENT_SECRET, JSON.stringify([DOMAIN_C])],
  );
  // Existing accounts the auto-link policy is tested against (all passwordless — the password guard is older).
  const mkUser = async (id: string, email: string, role: string, tenant: string | null) => {
    await client.query("INSERT INTO users (id, email, first_name, last_name, role, tenant_id, is_active) VALUES ($1,$2,$3,'',$4,$5,true)", [id, email, email.split("@")[0], role, tenant]);
  };
  const U_ANALYST_B = `u-analyst-b-${RUN}`, U_SUPER_B = `u-super-b-${RUN}`, U_VIEWER_B = `u-viewer-b-${RUN}`, U_VIEWER_A_OTHER = `u-viewer-elsewhere-${RUN}`;
  await mkUser(U_ANALYST_B, `carol@${DOMAIN_B}`, "analyst", TENANT_B);       // above B's ceiling (viewer)
  await mkUser(U_SUPER_B, `root@${DOMAIN_B}`, "superadmin", TENANT_B);       // never
  await mkUser(U_VIEWER_B, `dave@${DOMAIN_B}`, "viewer", TENANT_B);          // within the ceiling → links
  await mkUser(U_VIEWER_A_OTHER, `erin@${DOMAIN_A}`, "viewer", TENANT_C);    // right domain, wrong tenant
  const cleanupSql = async () => {
    await client.query("DELETE FROM sso_identity_links WHERE config_id = ANY($1)", [[CFG_A, CFG_B, CFG_C, "env:saml"]]).catch(() => {});
    await client.query("DELETE FROM sso_configs WHERE id = ANY($1::uuid[])", [[CFG_A, CFG_B, CFG_C]]).catch(() => {});
    await client.query("DELETE FROM users WHERE email LIKE $1", [`%-${RUN}.test`]).catch(() => {});
    await client.query("DELETE FROM tenants WHERE id = ANY($1)", [[TENANT_A, TENANT_B, TENANT_C]]).catch(() => {});
  };

  try {
    // ── 1. Discovery ────────────────────────────────────────────────────────
    console.log("\n── 1. e-mail-first discovery ──");
    const dA = await http("POST", "/api/auth/sso/discover", { json: { email: `Someone@${DOMAIN_A.toUpperCase()}` } });
    ok(dA.status === 200 && dA.json?.sso === true, "a configured domain discovers SSO (case-insensitively)");
    ok(dA.json?.providers?.length === 1 && dA.json.providers[0].protocol === "saml" && dA.json.providers[0].configId === CFG_A,
      "…naming tenant A's SAML config");
    ok(dA.json?.providers?.[0]?.loginUrl === `/api/auth/sso/start?config=${CFG_A}`, "…with the per-config start URL");
    ok(!JSON.stringify(dA.json).includes(IDP_CERT.slice(30, 60)) && !("entryPoint" in (dA.json.providers[0] || {})), "…and no IdP detail (cert / entry point) leaks");
    const dC = await http("POST", "/api/auth/sso/discover", { json: { email: `x@${DOMAIN_C}` } });
    ok(dC.json?.sso === true && dC.json?.providers?.[0]?.protocol === "oidc" && dC.json.providers[0].configId === CFG_C, "a domain configured for OIDC discovers the OIDC config");
    const dUnknown = await http("POST", "/api/auth/sso/discover", { json: { email: `x@${DOMAIN_NONE}` } });
    const superRow = (await client.query("SELECT email FROM users WHERE role = 'superadmin' AND password_hash IS NOT NULL LIMIT 1")).rows[0];
    const dExistingNoSso = await http("POST", "/api/auth/sso/discover", { json: { email: superRow?.email || `admin@no-sso-${RUN}.test` } });
    ok(dUnknown.status === 200 && dUnknown.json?.sso === false, "an unknown domain answers { sso: false }");
    ok(dUnknown.status === dExistingNoSso.status && dUnknown.body === dExistingNoSso.body,
      `an EXISTING account's domain without SSO answers byte-identically to an unknown domain (${dUnknown.body})`);
    const dJunk = await http("POST", "/api/auth/sso/discover", { json: { email: "not-an-email" } });
    ok(dJunk.status === 200 && dJunk.body === dUnknown.body, "a malformed address answers identically too");

    // ── 2. Login through tenant A ───────────────────────────────────────────
    console.log("\n── 2. SP-initiated SAML login through tenant A's config ──");
    const sA = await startSaml(`/api/auth/sso/start?config=${CFG_A}`);
    ok(sA.acs === acsA, `the AuthnRequest carries A's per-config ACS (${sA.acs})`);
    ok(sA.location.startsWith(`${ISSUER}/saml/sso?`), "…and is sent to A's entry point");
    const aliceSub = `alice-nameid-${RUN}`;
    const r1 = buildSamlResponse({ destination: acsA, audience: SHARED_SP_ISSUER, nameId: aliceSub, email: `alice@${DOMAIN_A}`, inResponseTo: sA.requestId, groups: "siem-admins", role: "superadmin" });
    const cbA = await http("POST", `/api/auth/sso/${CFG_A}/callback`, { cookie: sA.cookie, form: { SAMLResponse: r1.b64 } });
    ok(cbA.status === 302 && cbA.location === "/", `A's callback accepts A's assertion and redirects home (got ${cbA.status} ${cbA.location} ${cbA.body.slice(0, 100)})`);
    const aliceCookie = cookieOf(cbA, sA.cookie);
    ok(!!cbA.setCookie && cbA.setCookie !== sA.cookie, "the session was regenerated at login (new cookie)");
    const alice = await whoami(aliceCookie);
    ok(alice?.email === `alice@${DOMAIN_A}` && alice?.tenantId === TENANT_A, `alice is signed in to tenant A (${JSON.stringify({ email: alice?.email, tenantId: alice?.tenantId })})`);
    ok(alice?.role === "admin", `her role comes from A's group map (admin), not the asserted role claim 'superadmin' (got ${alice?.role})`);
    const linkA = (await client.query("SELECT user_id, tenant_id, protocol FROM sso_identity_links WHERE config_id = $1 AND subject = $2", [CFG_A, aliceSub])).rows[0];
    ok(linkA && linkA.user_id === alice?.id && linkA.tenant_id === TENANT_A && linkA.protocol === "saml", "the (config A, NameID) → alice link was persisted");
    if (srvLog.length && !alice) console.log(srvLog.slice(-25).join(""));

    // ── 3. Cross-tenant: A's assertion at B's callback ──────────────────────
    console.log("\n── 3. a valid tenant-A assertion presented at tenant B's callback ──");
    // IdP-initiated (no InResponseTo), same certificate, same SP entity id: only
    // the Destination names which configuration it was minted for.
    const evil = buildSamlResponse({ destination: acsA, audience: SHARED_SP_ISSUER, nameId: `mallory-${RUN}`, email: `mallory@${DOMAIN_B}` });
    const cbB = await http("POST", `/api/auth/sso/${CFG_B}/callback`, { form: { SAMLResponse: evil.b64 } });
    const mallory = await whoami(cookieOf(cbB));
    ok(cbB.status === 302 && /\/login\?error=/.test(cbB.location) && !mallory,
      `B's callback REFUSES an assertion minted for A (got ${cbB.status} ${cbB.location}; session=${mallory ? "MINTED" : "none"})`);
    ok((await client.query("SELECT 1 FROM users WHERE email = $1", [`mallory@${DOMAIN_B}`])).rowCount === 0, "…and provisioned nothing into B");
    // The control has to be the IDENTICAL assertion at both callbacks, or the
    // pair proves nothing about the configuration binding. `evil` cannot be it:
    // it carries a DOMAIN_B address, which A's own allowlist refuses for a
    // reason that has nothing to do with which config minted it — so presenting
    // it at A would be refused too, and a "both refused" pair is not a control.
    //
    // So the pair is split. `evil` carries an address B WOULD accept, which is
    // what makes B's refusal attributable to the Destination/config binding
    // rather than to the domain policy. `control` carries an A address and is
    // presented at BOTH callbacks: refused at B, accepted at A. Same bytes,
    // same certificate, same SP entity id, same lack of InResponseTo — only the
    // callback differs.
    const controlSub = `control-${RUN}`;
    const control = buildSamlResponse({ destination: acsA, audience: SHARED_SP_ISSUER, nameId: controlSub, email: `control@${DOMAIN_A}` });
    const ctlB = await http("POST", `/api/auth/sso/${CFG_B}/callback`, { form: { SAMLResponse: control.b64 } });
    ok(ctlB.status === 302 && /\/login\?error=/.test(ctlB.location) && !(await whoami(cookieOf(ctlB))),
      `B's callback refuses it too (got ${ctlB.status} ${ctlB.location})`);
    const cbA2 = await http("POST", `/api/auth/sso/${CFG_A}/callback`, { form: { SAMLResponse: control.b64 } });
    ok(cbA2.status === 302 && cbA2.location === "/",
      `the SAME assertion is accepted at A's own callback (so the refusal was about the configuration, not the assertion) (got ${cbA2.status} ${cbA2.location})`);
    ok((await whoami(cookieOf(cbA2)))?.tenantId === TENANT_A, "…and the resulting session is in tenant A");
    // ── 4. Replay ───────────────────────────────────────────────────────────
    console.log("\n── 4. replay ──");
    const replay = await http("POST", `/api/auth/sso/${CFG_A}/callback`, { form: { SAMLResponse: control.b64 } });
    ok(replay.status === 302 && /\/login\?error=/.test(replay.location) && !(await whoami(cookieOf(replay))), "the same assertion presented again is refused (single-use, fleet-wide guard)");

    // ── 5. Auto-link policy ─────────────────────────────────────────────────
    console.log("\n── 5. e-mail auto-link policy (tenant B: ceiling = viewer) ──");
    const tryB = async (nameId: string, email: string) => {
      const r = buildSamlResponse({ destination: acsB, audience: SHARED_SP_ISSUER, nameId, email });
      const cb = await http("POST", `/api/auth/sso/${CFG_B}/callback`, { form: { SAMLResponse: r.b64 } });
      return { cb, me: await whoami(cookieOf(cb)) };
    };
    const carol = await tryB(`carol-${RUN}`, `carol@${DOMAIN_B}`);
    ok(/\/login\?error=/.test(carol.cb.location) && !carol.me, "an existing ANALYST (above B's viewer ceiling) is NOT auto-linked");
    const rootB = await tryB(`root-${RUN}`, `root@${DOMAIN_B}`);
    ok(/\/login\?error=/.test(rootB.cb.location) && !rootB.me, "an existing SUPERADMIN is never auto-linked");
    ok((await client.query("SELECT count(*)::int n FROM sso_identity_links WHERE user_id = ANY($1)", [[U_ANALYST_B, U_SUPER_B]])).rows[0].n === 0, "…and no link row was written for either");
    const dave = await tryB(`dave-${RUN}`, `dave@${DOMAIN_B}`);
    ok(dave.cb.location === "/" && dave.me?.id === U_VIEWER_B && dave.me?.role === "viewer", "an existing VIEWER (within the ceiling, same tenant) is linked and signed in");
    const erin = await (async () => {
      const r = buildSamlResponse({ destination: acsA, audience: SHARED_SP_ISSUER, nameId: `erin-${RUN}`, email: `erin@${DOMAIN_A}` });
      const cb = await http("POST", `/api/auth/sso/${CFG_A}/callback`, { form: { SAMLResponse: r.b64 } });
      return { cb, me: await whoami(cookieOf(cb)) };
    })();
    ok(/\/login\?error=/.test(erin.cb.location) && !erin.me, "an account in a DIFFERENT tenant (right e-mail domain) is not auto-linked");

    // ── 6. Subject binding survives an e-mail change ────────────────────────
    console.log("\n── 6. second login binds by subject ──");
    const renamed = buildSamlResponse({ destination: acsA, audience: SHARED_SP_ISSUER, nameId: aliceSub, email: `alice.renamed@${DOMAIN_A}` });
    const cbRen = await http("POST", `/api/auth/sso/${CFG_A}/callback`, { form: { SAMLResponse: renamed.b64 } });
    const aliceAgain = await whoami(cookieOf(cbRen));
    ok(cbRen.location === "/" && aliceAgain?.id === alice?.id && aliceAgain?.email === `alice@${DOMAIN_A}`,
      `the same NameID with a CHANGED e-mail signs in as the SAME account (${aliceAgain?.id === alice?.id ? "same id" : "different id"}, email=${aliceAgain?.email})`);
    ok((await client.query("SELECT 1 FROM users WHERE email = $1", [`alice.renamed@${DOMAIN_A}`])).rowCount === 0, "…and no second account was provisioned for the new address");

    // ── 7. Legacy callback is env-only ──────────────────────────────────────
    console.log("\n── 7. the legacy /api/auth/saml/callback is the env strategy's alone ──");
    const legacyA = buildSamlResponse({ destination: acsA, audience: SHARED_SP_ISSUER, nameId: aliceSub, email: `alice@${DOMAIN_A}` });
    const lg = await http("POST", `/api/auth/saml/callback?tenant=${TENANT_A}`, { form: { SAMLResponse: legacyA.b64 } });
    ok(lg.status === 400 && /api\/auth\/sso\//.test(lg.json?.message || "") && !(await whoami(cookieOf(lg))),
      `a stored config's assertion at the legacy callback (with ?tenant= naming A) is refused with the ACS to register (got ${lg.status})`);

    // ── 8. Env-configured platform SAML still works ─────────────────────────
    console.log("\n── 8. the env-configured platform SAML (the default every install keeps) ──");
    const sEnv = await startSaml("/api/auth/saml");
    ok(sEnv.acs === `${BASE}/api/auth/saml/callback`, `the env AuthnRequest carries SAML_CALLBACK_URL (${sEnv.acs})`);
    const envUser = `envuser@env-${RUN}.test`;
    const rEnv = buildSamlResponse({ destination: `${BASE}/api/auth/saml/callback`, audience: ENV_SP_ISSUER, nameId: `env-nameid-${RUN}`, email: envUser, inResponseTo: sEnv.requestId });
    const cbEnv = await http("POST", "/api/auth/saml/callback", { cookie: sEnv.cookie, form: { SAMLResponse: rEnv.b64 } });
    const envMe = await whoami(cookieOf(cbEnv, sEnv.cookie));
    ok(cbEnv.location === "/" && envMe?.email === envUser && envMe?.role === "analyst",
      `env SAML login provisions and signs in as analyst in the default tenant (got ${cbEnv.status} ${cbEnv.location} ${JSON.stringify({ email: envMe?.email, role: envMe?.role, tenantId: envMe?.tenantId })})`);
    ok((await client.query("SELECT 1 FROM sso_identity_links WHERE config_id = 'env:saml' AND subject = $1", [`env-nameid-${RUN}`])).rowCount === 1, "…and the env identity is linked under env:saml for subject binding next time");
    const providers = await http("GET", `/api/auth/sso/providers?tenant=${TENANT_A}`);
    ok(providers.json?.providers?.some((p: any) => p.configId === CFG_A && p.loginUrl === `/api/auth/sso/start?config=${CFG_A}`), "/api/auth/sso/providers advertises A's stored config with its per-config start URL");
    const byHost = await http("GET", `/api/auth/sso/providers?tenant=a-${RUN}.sso.test`);
    ok(byHost.json?.providers?.some((p: any) => p.configId === CFG_A), "…and resolves it by host hint");
    const meta = await http("GET", `/api/auth/sso/${CFG_A}/metadata`);
    ok(meta.status === 200 && meta.body.includes(`entityID="${SHARED_SP_ISSUER}"`) && meta.body.includes(`Location="${acsA}"`), "per-config SP metadata names the config's entity id and ACS");

    // ── 9. OIDC ─────────────────────────────────────────────────────────────
    console.log("\n── 9. per-tenant OIDC (stored config, real code flow against the local issuer) ──");
    const runOidc = async (identity: typeof nextIdentity) => {
      nextIdentity = identity;
      const start = await http("GET", `/api/auth/sso/start?config=${CFG_C}`);
      if (start.status !== 302) return { start, back: null as Reply | null, cb: null as Reply | null, me: null as any, callbackUrl: "" };
      const authz = new URL(start.location);
      const back = await http("GET", authz.href);            // the fake issuer redirects straight back with a code
      const callbackUrl = back.location;
      const cb = await http("GET", callbackUrl, { cookie: cookieOf(start) });
      return { start, back, cb, me: await whoami(cookieOf(cb, cookieOf(start))), callbackUrl, cookie: cookieOf(start) };
    };
    const o1 = await runOidc({ sub: `oidc-sub-1-${RUN}`, email: `frank@${DOMAIN_C}`, groups: ["siem-admins"] });
    ok(o1.start.status === 302 && o1.start.location.startsWith(`${ISSUER}/authorize?`), `OIDC start redirects to the issuer's authorization endpoint (got ${o1.start.status} ${o1.start.body.slice(0, 160)})`);
    if (o1.start.status === 302) {
      const authz = new URL(o1.start.location);
      ok(authz.searchParams.get("redirect_uri") === `${BASE}/api/auth/sso/${CFG_C}/callback`, "…with the per-config redirect_uri");
      ok(authz.searchParams.get("code_challenge_method") === "S256", "…using PKCE");
    }
    ok(o1.cb?.status === 302 && o1.cb.location === "/" && o1.me?.email === `frank@${DOMAIN_C}` && o1.me?.tenantId === TENANT_C,
      `the code flow completes and signs frank in to tenant C (got ${o1.cb?.status} ${o1.cb?.location} ${JSON.stringify({ email: o1.me?.email, tenantId: o1.me?.tenantId })})`);
    ok(o1.me?.role === "analyst", `frank is provisioned at C's ceiling (default analyst, no group map → the groups claim cannot elevate; got ${o1.me?.role})`);
    ok((await client.query("SELECT 1 FROM sso_identity_links WHERE config_id = $1 AND subject = $2 AND user_id = $3", [CFG_C, `oidc-sub-1-${RUN}`, o1.me?.id || ""])).rowCount === 1, "the (config C, sub) → frank link was persisted");
    if (o1.cb && o1.callbackUrl) {
      const again = await http("GET", o1.callbackUrl, { cookie: o1.cookie });
      ok(/\/login\?error=/.test(again.location) && !(await whoami(cookieOf(again))), "replaying the OIDC callback (same code + state) is refused");
    }
    const o2 = await runOidc({ sub: `oidc-sub-1-${RUN}`, email: `frank.renamed@${DOMAIN_C}` });
    ok(o2.me?.id === o1.me?.id && o2.me?.email === `frank@${DOMAIN_C}`, "a second OIDC login with the same sub and a CHANGED e-mail binds to the same account");
    const o3 = await runOidc({ sub: `oidc-sub-2-${RUN}`, email: `grace@${DOMAIN_C}`, email_verified: false });
    ok(o3.cb !== null && /\/login\?error=/.test(o3.cb.location) && !o3.me, "an explicitly UNVERIFIED e-mail is refused (as the env OIDC path refuses it)");
    await client.query("UPDATE users SET tenant_id = $1 WHERE id = $2", [TENANT_C, U_ANALYST_B]).catch(() => {});
    const o4 = await runOidc({ sub: `oidc-sub-3-${RUN}`, email: `carol@${DOMAIN_B}`, email_verified: true });
    ok(o4.cb !== null && /\/login\?error=/.test(o4.cb.location) && !o4.me, "OIDC refuses a domain outside C's allowlist even for a verified e-mail");
    if (o1.cb && !o1.me) console.log(srvLog.slice(-30).join(""));

    // ── 10. Session / login-event recording parity ──────────────────────────
    console.log("\n── 10. session + login-event recording for per-tenant logins ──");
    const sessRows = (await client.query("SELECT count(*)::int n FROM session_audit WHERE user_id = ANY($1)", [[alice?.id || "", o1.me?.id || "", U_VIEWER_B]])).rows[0].n;
    ok(sessRows >= 3, `session_audit rows exist for the per-tenant SAML + OIDC logins (${sessRows} — the max-concurrent cap keys off these)`);
    const evRows = (await client.query("SELECT count(*)::int n FROM login_events WHERE user_id = ANY($1) AND success = true", [[alice?.id || "", o1.me?.id || ""]])).rows[0].n;
    ok(evRows >= 2, `login_events rows exist for them (${evRows})`);
    const envSess = (await client.query("SELECT count(*)::int n FROM session_audit WHERE user_id = $1", [envMe?.id || ""])).rows[0].n;
    ok(envSess >= 1, "the env SAML login now records a session_audit row too (it did not before)");
  } finally {
    await cleanupSql();
    await client.end();
    cleanup();
  }

  console.log(`\n${failed === 0 ? "✅" : "❌"} per-tenant-sso-login: ${passed} passed, ${failed} failed`);
  if (failed) { console.log("\nFailures:\n" + fails.map((f) => "  - " + f).join("\n")); process.exit(1); }
  process.exit(0);
}

main().catch((e) => { console.error(e); cleanup(); process.exit(1); });
