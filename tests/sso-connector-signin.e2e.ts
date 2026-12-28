/** ExSIEM — release regression test. */
/**
 * An admin connects an identity provider through the SSO page, and someone signs
 * in with the button it puts on the login page — in a real browser, against a
 * real server and a local OpenID Connect provider.
 *
 *   1. Sign-in & Access → SSO → "Other OpenID Connect": the wizard shows the
 *      redirect URI before anything is saved; the admin pastes the issuer,
 *      client ID and secret, tests the connection and turns it on.
 *   2. The provider is listed as On, and the stored connector carries the id
 *      in that redirect URI.
 *   3. Signed out, the login page shows "Sign in with SSO". Clicking it goes
 *      to the provider and back, and the person lands signed in, with an
 *      account created at the role the wizard chose. The provider was sent
 *      exactly the redirect URI the wizard showed.
 *   4. A sign-in the connector refuses (an e-mail outside the allowed domain)
 *      comes back to the login page with the reason, not a blank form.
 *
 * The server must allow a plain-http provider on loopback
 * (EXSIEM_ALLOW_INSECURE_SSO_URLS=true, EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS=true)
 * and must NOT set PUBLIC_BASE_URL — the wizard's own-address path is part of
 * what this checks.
 *
 * usage: npx tsx tests/sso-connector-signin.e2e.ts <base-url> <admin-email> <admin-password>
 *        (SCREENSHOT_DIR=… keeps screenshots of the wizard, the list and the login page)
 */
import { chromium, type Page } from "playwright-core";
import { browserLaunchOptions, withShortTmp, NO_BROWSER_HELP } from "./_browser";
import { createServer, type Server } from "node:http";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { generateKeyPairSync, randomBytes, sign as cryptoSign } from "node:crypto";
import { freePort } from "./_free-port";

const [BASE, EMAIL, PASSWORD] = process.argv.slice(2).filter((a) => !a.startsWith("--"));
if (!BASE || !EMAIL || !PASSWORD) { console.log("usage: npx tsx tests/sso-connector-signin.e2e.ts <base-url> <admin-email> <admin-password>"); process.exit(2); }
const SHOTS = process.env.SCREENSHOT_DIR || "";
let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };
const RUN = randomBytes(4).toString("hex");
const DOMAIN = `sso-e2e-${RUN}.test`;

// ── a local OpenID Connect provider ─────────────────────────────────────────
const IDP_PORT = await freePort();
const ISSUER = `http://127.0.0.1:${IDP_PORT}`;
const CLIENT_ID = `exsiem-e2e-${RUN}`;
const CLIENT_SECRET = `secret-${randomBytes(12).toString("hex")}`;
const keys = generateKeyPairSync("rsa", { modulusLength: 2048 });
const jwk = { ...(keys.publicKey.export({ format: "jwk" }) as any), kid: "e2e", use: "sig", alg: "RS256" };
const b64u = (b: Buffer | string) => Buffer.from(b).toString("base64url");
let nextEmail = `someone@${DOMAIN}`;
const redirectUrisSeen: string[] = [];
const codes = new Map<string, { email: string; nonce?: string }>();

const idp: Server = createServer((req, res) => {
  const url = new URL(req.url || "/", ISSUER);
  const json = (s: number, b: unknown) => { res.writeHead(s, { "content-type": "application/json" }); res.end(JSON.stringify(b)); };
  if (url.pathname === "/.well-known/openid-configuration") {
    return json(200, {
      issuer: ISSUER, authorization_endpoint: `${ISSUER}/authorize`, token_endpoint: `${ISSUER}/token`, jwks_uri: `${ISSUER}/jwks`,
      response_types_supported: ["code"], subject_types_supported: ["public"], id_token_signing_alg_values_supported: ["RS256"],
      code_challenge_methods_supported: ["S256"], token_endpoint_auth_methods_supported: ["client_secret_post", "client_secret_basic"],
      scopes_supported: ["openid", "email", "profile"],
    });
  }
  if (url.pathname === "/jwks") return json(200, { keys: [jwk] });
  if (url.pathname === "/authorize") {
    const redirectUri = url.searchParams.get("redirect_uri") || "";
    redirectUrisSeen.push(redirectUri);
    const code = `c-${randomBytes(10).toString("hex")}`;
    codes.set(code, { email: nextEmail, nonce: url.searchParams.get("nonce") ?? undefined });
    const back = new URL(redirectUri);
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
      const entry = codes.get(form.get("code") || "");
      const auth = req.headers.authorization || "";
      const basic = auth.startsWith("Basic ") && Buffer.from(auth.slice(6), "base64").toString() === `${encodeURIComponent(CLIENT_ID)}:${encodeURIComponent(CLIENT_SECRET)}`;
      const post = form.get("client_id") === CLIENT_ID && form.get("client_secret") === CLIENT_SECRET;
      if (!entry || !(basic || post)) return json(400, { error: "invalid_grant" });
      const now = Math.floor(Date.now() / 1000);
      const claims: Record<string, unknown> = {
        iss: ISSUER, aud: CLIENT_ID, sub: `sub-${entry.email}`, iat: now, exp: now + 300, email: entry.email,
        email_verified: true, given_name: "Sso", family_name: "Person", jti: `j-${randomBytes(8).toString("hex")}`,
        ...(entry.nonce ? { nonce: entry.nonce } : {}),
      };
      const h = b64u(JSON.stringify({ alg: "RS256", typ: "JWT", kid: "e2e" }));
      const b = b64u(JSON.stringify(claims));
      const idToken = `${h}.${b}.${b64u(cryptoSign("sha256", Buffer.from(`${h}.${b}`), keys.privateKey))}`;
      return json(200, { access_token: `at-${RUN}`, token_type: "Bearer", expires_in: 300, id_token: idToken });
    });
    return;
  }
  res.writeHead(404); res.end();
});
await new Promise<void>((r) => idp.listen(IDP_PORT, "127.0.0.1", () => r()));

// ── the admin's session ─────────────────────────────────────────────────────
let cookie = "";
async function api(path: string, init: any = {}) {
  const headers: Record<string, string> = { "x-requested-with": "XMLHttpRequest", ...(init.headers ?? {}) };
  if (init.json !== undefined) headers["content-type"] = "application/json";
  if (cookie) headers["cookie"] = cookie;
  const res = await fetch(`${BASE}${path}`, { ...init, headers, body: init.json !== undefined ? JSON.stringify(init.json) : init.body });
  const sc = res.headers.getSetCookie?.() ?? [];
  if (sc.length) cookie = sc.map((c) => c.split(";")[0]).join("; ");
  const text = await res.text(); let json: any = null; try { json = JSON.parse(text); } catch {}
  return { status: res.status, json, text };
}
const login = await api("/api/auth/login", { method: "POST", json: { email: EMAIL, password: PASSWORD } });
ok(login.status === 200, `admin signed in as ${EMAIL} (${login.status})`);
const REPO = join(dirname(fileURLToPath(import.meta.url)), "..");
const EULA_VERSION = /export const EULA_VERSION = "([^"]+)"/.exec(readFileSync(join(REPO, "client/src/components/EulaModal.tsx"), "utf8"))?.[1] ?? "2.0";
await api("/api/auth/accept-eula", { method: "POST", json: { version: EULA_VERSION } }).catch(() => {});
// A tenant has one OIDC connector. Clear one an earlier run of THIS test left
// (a loopback provider); refuse to touch any other — this must never remove a
// real connector from a server it is pointed at.
for (const c of (await api("/api/sso-configs")).json?.configs ?? []) {
  if (c.protocol !== "oidc") continue;
  if (/^http:\/\/127\.0\.0\.1:\d+$/.test(String(c.issuerUrl ?? ""))) { await api(`/api/sso-configs/${c.id}`, { method: "DELETE" }); continue; }
  console.log(`This tenant already has an OIDC connector (${c.issuerUrl}). The test would replace it — run it against a test server.`);
  process.exit(2);
}

const launchOpts: any = { args: ["--no-sandbox"] };
Object.assign(launchOpts, browserLaunchOptions(launchOpts.args));
const browser = await withShortTmp((env) => chromium.launch({ ...launchOpts, env: env as Record<string, string> })).catch((e) => { console.error(NO_BROWSER_HELP); throw e; });
const shot = async (page: Page, name: string) => { if (SHOTS) await page.screenshot({ path: join(SHOTS, `${name}.png`), fullPage: true }).catch(() => {}); };
const errors: string[] = [];
let connectorId = "";

try {
  console.log("\n1. the admin connects a provider in the wizard");
  const adminCtx = await browser.newContext({ deviceScaleFactor: 1, viewport: { width: 1280, height: 900 } });
  await adminCtx.addCookies(cookie.split("; ").map((kv) => { const i = kv.indexOf("="); return { name: kv.slice(0, i), value: kv.slice(i + 1), url: BASE }; }));
  const admin = await adminCtx.newPage();
  admin.on("pageerror", (e) => errors.push(String(e)));
  await admin.goto(`${BASE}/sso-config`, { waitUntil: "domcontentloaded", timeout: 30000 });
  await admin.getByTestId("tile-microsoft").waitFor({ timeout: 30000 });
  ok(await admin.getByTestId("tile-google").isVisible() && await admin.getByTestId("tile-okta").isVisible(), "the page offers Microsoft, Google and Okta by name");
  await shot(admin, "1-sso-page");

  // Microsoft: the wizard asks for what Entra shows, and refuses its shared endpoint.
  await admin.getByTestId("tile-microsoft").click();
  const msWizard = admin.getByTestId("connector-wizard-microsoft");
  await msWizard.waitFor({ timeout: 10000 });
  ok(await admin.getByTestId("input-directoryId").isVisible() && await admin.getByTestId("input-clientId").isVisible(),
    "Microsoft's setup asks for the Directory (tenant) ID and Application (client) ID");
  ok(/xms_edov/.test((await msWizard.textContent()) ?? ""), "…and tells the admin to add the xms_edov claim existing accounts are matched by");
  await admin.getByTestId("input-directoryId").fill("common");
  await admin.getByTestId("input-clientId").fill("11111111-2222-4333-8444-555555555555");
  await admin.getByTestId("input-clientSecret").fill("x");
  await admin.getByTestId("button-test-connector").click();
  const msProblems = (await admin.getByTestId("wizard-problems").textContent({ timeout: 5000 }).catch(() => "")) ?? "";
  ok(/any Microsoft tenant/.test(msProblems), `…and refuses Entra's shared 'common' endpoint before sending anything (${msProblems.slice(0, 120)})`);
  await shot(admin, "1b-microsoft-wizard");
  await admin.keyboard.press("Escape");
  await msWizard.waitFor({ state: "detached", timeout: 5000 }).catch(() => {});

  await admin.getByTestId("tile-oidc").click();
  const wizard = admin.getByTestId("connector-wizard-oidc");
  await wizard.waitFor({ timeout: 10000 });
  const shownRedirect = (await admin.getByTestId("step-redirectUri").first().textContent())?.trim() ?? "";
  const m = /\/api\/auth\/sso\/([0-9a-f-]{36})\/callback$/.exec(shownRedirect);
  ok(!!m && shownRedirect.startsWith(BASE), `the wizard shows the redirect URI to register before anything is saved (${shownRedirect})`);
  connectorId = m?.[1] ?? "";

  await admin.getByTestId("input-issuerUrl").fill(ISSUER);
  await admin.getByTestId("input-clientId").fill(CLIENT_ID);
  await admin.getByTestId("input-clientSecret").fill(CLIENT_SECRET);
  await admin.getByTestId("input-domains").fill(DOMAIN);
  await admin.getByTestId("button-test-connector").click();
  const result = admin.getByTestId("wizard-test-result");
  await result.waitFor({ timeout: 30000 }).catch(() => {});
  const resultText = (await result.textContent().catch(() => "")) ?? "";
  const problems = (await admin.getByTestId("wizard-problems").textContent().catch(() => "")) ?? "";
  ok(/discovery|Fetched/i.test(resultText) && !problems, `Test connection reaches the provider (${(resultText || problems).slice(0, 160)})`);
  await shot(admin, "2-wizard");

  await admin.getByTestId("button-save-on").click();
  await wizard.waitFor({ state: "detached", timeout: 15000 }).catch(() => {});
  const stillOpenProblems = (await admin.getByTestId("wizard-problems").textContent().catch(() => "")) ?? "";
  ok(!(await wizard.isVisible().catch(() => false)), `Save and turn on closes the wizard${stillOpenProblems ? ` (problems: ${stillOpenProblems.slice(0, 200)})` : ""}`);

  console.log("\n2. it is listed as on, under the id the wizard showed");
  const row = admin.getByTestId(`connector-${connectorId}`);
  await row.waitFor({ timeout: 15000 }).catch(() => {});
  ok(/On/.test((await row.textContent().catch(() => "")) ?? ""), "the provider is listed as On");
  await shot(admin, "3-connected");
  const stored = (await api("/api/sso-configs")).json?.configs?.find((c: any) => c.id === connectorId);
  ok(stored?.enabled === true && stored?.protocol === "oidc", "the stored connector carries the id in the redirect URI and is enabled");
  ok(stored?.clientSecret === "***", "…and its secret is stored, masked on read");
  await adminCtx.close();

  console.log("\n3. someone signs in with the login page's button");
  const userCtx = await browser.newContext({ deviceScaleFactor: 1, viewport: { width: 1280, height: 900 } });
  const user = await userCtx.newPage();
  user.on("pageerror", (e) => errors.push(String(e)));
  await user.goto(`${BASE}/login`, { waitUntil: "domcontentloaded", timeout: 30000 });
  const button = user.getByRole("button", { name: /Sign in with SSO/ });
  await button.waitFor({ timeout: 20000 }).catch(() => {});
  ok(await button.isVisible().catch(() => false), "the login page shows “Sign in with SSO”");
  await shot(user, "4-login-page");
  nextEmail = `someone@${DOMAIN}`;
  await button.click({ timeout: 5000 }).catch(() => {});
  await user.waitForURL((u) => u.origin === new URL(BASE).origin && !u.pathname.startsWith("/login") && !u.pathname.startsWith("/api/"), { timeout: 30000 }).catch(() => {});
  ok(!new URL(user.url()).pathname.startsWith("/login"), `the round trip ends signed in (${user.url()})`);
  const me = await user.evaluate(async () => { const r = await fetch("/api/auth/user", { credentials: "include" }); return r.ok ? r.json() : null; }) as any;
  ok(me?.email === `someone@${DOMAIN}`, `…as the person the provider vouched for (${me?.email ?? "no session"})`);
  ok(me?.role === "viewer", `…with an account created at the wizard's role (${me?.role})`);
  ok(redirectUrisSeen.length > 0 && redirectUrisSeen.every((u) => u === `${BASE}/api/auth/sso/${connectorId}/callback`),
    `the provider was sent exactly the redirect URI the wizard showed (${redirectUrisSeen[0] ?? "none"})`);
  await userCtx.close();

  console.log("\n4. a refused sign-in says so");
  const outsider = await browser.newContext();
  const o = await outsider.newPage();
  await o.goto(`${BASE}/login`, { waitUntil: "domcontentloaded", timeout: 30000 });
  nextEmail = `intruder@not-${DOMAIN}`;
  await o.getByRole("button", { name: /Sign in with SSO/ }).click({ timeout: 20000 }).catch(() => {});
  await o.waitForURL(/\/login\?error=sso_failed/, { timeout: 30000 }).catch(() => {});
  const alert = (await o.getByText(/Single sign-on did not complete/).textContent({ timeout: 10000 }).catch(() => "")) ?? "";
  ok(/error=sso_failed/.test(o.url()) && /did not complete/.test(alert), `an e-mail outside the allowed domain is refused, and the login page explains it (${o.url()})`);
  await shot(o, "5-refused");
  await outsider.close();
  ok(errors.length === 0, `no uncaught page errors (${errors.slice(0, 2).join(" | ") || "none"})`);
} finally {
  if (connectorId) await api(`/api/sso-configs/${connectorId}`, { method: "DELETE" }).catch(() => {});
  await browser.close();
  idp.close();
}

console.log(`\n${failed === 0 ? "✅" : "❌"} sso-connector-signin: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
