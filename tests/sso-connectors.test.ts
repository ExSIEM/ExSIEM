/** ExSIEM — release regression test. */
/**
 * Sign-in connectors: an admin connects Microsoft, Google or Okta by name.
 *
 * The SSO page used to list SAML_* / LDAP_* environment variables and say
 * "changes require a server restart", while server/ssoConfig.ts already stored
 * per-tenant OIDC and SAML configurations nobody could reach from the UI, and
 * the login page had no SSO button at all. Connecting Entra ID meant knowing its
 * issuer URL, its scopes and its claims.
 *
 * shared/ssoProviders.ts now holds the providers. This gate pins:
 *   1. the presets turn two or three pasted values into a working configuration
 *      (Entra issuer from the Directory ID, Google's issuer, Okta's from its
 *      domain) and refuse the values that would not work or not be safe;
 *   2. the server applies the same rules when a configuration is saved, so the
 *      API cannot skip them (Entra's shared "common" endpoint; Google with no
 *      domain);
 *   3. sign-in: Entra's xms_edov stands in for the email_verified it never
 *      sends, and a Google sign-in must be a Workspace account (hd) of an
 *      allowed domain — and server/ssoLogin.ts calls both;
 *   4. a connector can be created with the id the wizard chose, so the redirect
 *      URI it showed the admin is the one the server uses (live database);
 *   5. the page and the login screen use all of it.
 *
 * Run: DATABASE_URL=… npx tsx tests/sso-connectors.test.ts
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { randomUUID } from "node:crypto";
import type { AddressInfo } from "node:net";
import { requireLiveDb } from "./_require-live-db";
import {
  SSO_CONNECTORS, connectorToConfig, connectorForConfig, connectorValuesFromConfig, parseDomainList,
  effectiveEmailVerified, providerSignInRefusal, providerConfigProblems,
} from "../shared/ssoProviders";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const DIR = "72f988bf-86f1-41af-91ab-2d7cd011db47";
const APP = "11111111-2222-4333-8444-555555555555";

console.log("\n1. a few pasted values become a configuration");
{
  const ms = connectorToConfig("microsoft", { directoryId: DIR.toUpperCase(), clientId: APP, clientSecret: "s3cret" });
  ok(ms.errors.length === 0, `Microsoft with a Directory ID, app ID and secret is complete (${ms.errors.join("; ") || "no errors"})`);
  ok(ms.config.issuerUrl === `https://login.microsoftonline.com/${DIR}/v2.0`, `…its issuer is the directory's v2.0 issuer, lower-cased GUID (${ms.config.issuerUrl})`);
  ok(["openid", "profile", "email"].every((s) => ms.config.scopes?.includes(s)), "…with openid, profile and email scopes");
  ok(ms.config.displayName === "Microsoft", "…and the login button says Microsoft");

  const common = connectorToConfig("microsoft", { directoryId: "common", clientId: APP, clientSecret: "x" });
  ok(common.errors.some((e) => /any Microsoft tenant/.test(e)), "Microsoft's shared 'common' endpoint is refused — it accepts any Microsoft account");
  const domainForm = connectorToConfig("microsoft", { directoryId: "contoso.onmicrosoft.com", clientId: APP, clientSecret: "x" });
  ok(domainForm.errors.some((e) => /GUID/.test(e)), "a domain-form directory is refused with the reason (the discovery document names the GUID)");
  ok(connectorToConfig("microsoft", { directoryId: DIR, clientId: "not-a-guid", clientSecret: "x" }).errors.some((e) => /client\) ID is a GUID/.test(e)),
    "a malformed Application ID is caught before the save");

  const g = connectorToConfig("google", { clientId: "123-abc.apps.googleusercontent.com", clientSecret: "x" });
  ok(g.errors.length === 0 && g.config.issuerUrl === "https://accounts.google.com", "Google needs only its client ID and secret; the issuer is fixed");
  ok(connectorToConfig("google", { clientId: "123-abc", clientSecret: "x" }).errors.some((e) => /googleusercontent/.test(e)), "…and a client ID that is not Google's is caught");

  const okta = connectorToConfig("okta", { oktaDomain: "https://Acme.okta.com/", clientId: "0oa1", clientSecret: "x" });
  ok(okta.errors.length === 0 && okta.config.issuerUrl === "https://acme.okta.com", `Okta's issuer comes from its domain, pasted with or without https:// (${okta.config.issuerUrl})`);

  ok(connectorToConfig("oidc", { issuerUrl: "idp.example.com", clientId: "c", clientSecret: "x" }).errors.some((e) => /https:\/\//.test(e)), "a generic OIDC issuer must be a URL");
  ok(connectorToConfig("microsoft", { directoryId: DIR, clientId: APP }, { keepSecret: true }).errors.length === 0, "editing with the secret left blank keeps the stored one");
  ok(connectorToConfig("microsoft", { directoryId: DIR, clientId: APP }).errors.some((e) => /secret/i.test(e)), "…but a new connector needs one");

  // A stored row reads back into the same wizard.
  for (const [id, cfg] of [
    ["microsoft", { protocol: "oidc", issuerUrl: ms.config.issuerUrl }],
    ["google", { protocol: "oidc", issuerUrl: "https://accounts.google.com" }],
    ["okta", { protocol: "oidc", issuerUrl: "https://acme.okta.com" }],
    ["oidc", { protocol: "oidc", issuerUrl: "https://auth.example.com/realms/x" }],
    ["saml", { protocol: "saml", issuerUrl: null }],
  ] as const) ok(connectorForConfig(cfg) === id, `a stored ${id} configuration is recognised as ${id}`);
  ok(connectorValuesFromConfig({ protocol: "oidc", issuerUrl: ms.config.issuerUrl, clientId: APP }).directoryId === DIR, "…and its Directory ID is read back for editing");
  ok(JSON.stringify(parseDomainList("Acme.com, @b.org\nacme.com;c.io")) === JSON.stringify(["acme.com", "b.org", "c.io"]), "a typed domain list is normalised and de-duplicated");
  ok(SSO_CONNECTORS.every((c) => c.steps.some((s) => s.includes("{redirectUri}"))), "every connector's setup steps show the admin the redirect URI to register");
}

console.log("\n2. the server applies the same rules when a configuration is saved");
{
  process.env.DATABASE_URL ||= "postgresql://gate:gate@127.0.0.1:1/import_only";
  process.env.SESSION_SECRET ||= "sso-connectors-gate-session-secret-0123456789";
  const { validateSsoConfig } = await import("../server/ssoConfig");
  const base = { tenantId: "t", protocol: "oidc" as const, clientId: APP, clientSecret: "x", scopes: ["openid", "email", "profile"] };
  const common = await validateSsoConfig({ ...base, issuerUrl: "https://login.microsoftonline.com/common/v2.0" }, { skipReachabilityChecks: true });
  ok(!common.valid && common.errors.some((e) => /any Microsoft tenant/.test(e)), "an Entra 'common' issuer posted to the API is refused");
  const pinned = await validateSsoConfig({ ...base, issuerUrl: `https://login.microsoftonline.com/${DIR}/v2.0` }, { skipReachabilityChecks: true });
  ok(!pinned.errors.some((e) => /Microsoft|GUID/.test(e)), `an Entra issuer pinned to one directory passes the provider rule (${pinned.errors.join("; ") || "no errors"})`);
  const g = await validateSsoConfig({ ...base, issuerUrl: "https://accounts.google.com" }, { skipReachabilityChecks: true });
  ok(!g.valid && g.errors.some((e) => /Google sign-in needs at least one allowed Workspace domain/.test(e)), "a Google configuration with no allowed domain is refused");
  const g2 = await validateSsoConfig({ ...base, issuerUrl: "https://accounts.google.com", allowedEmailDomains: ["acme.com"] }, { skipReachabilityChecks: true });
  ok(!g2.errors.some((e) => /Google/.test(e)), "…and accepted once a domain is set");
  ok(providerConfigProblems({ issuerUrl: "https://auth.example.com" }).length === 0, "other providers are not touched by these rules");
  // The wizard leaves https to the server, which allows http only for a lab.
  delete process.env.EXSIEM_ALLOW_INSECURE_SSO_URLS;
  const plain = await validateSsoConfig({ ...base, issuerUrl: "http://idp.example.com" }, { skipReachabilityChecks: true });
  ok(!plain.valid && plain.errors.some((e) => /issuerUrl must use https/.test(e)), "a plain-http issuer is refused by the server (the authority on https)");
}

console.log("\n3. sign-in: what Microsoft and Google send");
{
  const MS = `https://login.microsoftonline.com/${DIR}/v2.0`;
  ok(effectiveEmailVerified(MS, { email: "a@acme.com", xms_edov: true }) === true, "Entra: xms_edov=true counts as a verified e-mail (Entra never sends email_verified)");
  ok(effectiveEmailVerified(MS, { email: "a@acme.com", xms_edov: "true" }) === true, "…in its string form too");
  ok(effectiveEmailVerified(MS, { email: "a@acme.com" }) === undefined, "…and without it the e-mail stays unverified");
  ok(effectiveEmailVerified(MS, { email: "a@acme.com", email_verified: false, xms_edov: true }) === false, "an explicit email_verified=false still wins");
  ok(effectiveEmailVerified("https://idp.example.com", { email: "a@acme.com", xms_edov: true }) === undefined, "xms_edov counts only from Microsoft's issuer");
  ok(effectiveEmailVerified("https://idp.example.com", { email_verified: true }) === true, "other providers' email_verified is passed through unchanged");

  const G = "https://accounts.google.com";
  ok(providerSignInRefusal(G, ["acme.com"], { email: "a@acme.com", hd: "acme.com" }) === null, "Google: a Workspace account of an allowed domain signs in");
  ok(/not a Workspace account/.test(providerSignInRefusal(G, ["acme.com"], { email: "a@acme.com" }) ?? ""), "Google: a personal account on the work address (no hd) is refused");
  ok(/not allowed/.test(providerSignInRefusal(G, ["acme.com"], { email: "a@acme.com", hd: "evil.com" }) ?? ""), "Google: another Workspace's account is refused");
  ok(providerSignInRefusal(G, [], { hd: "acme.com" }) !== null, "Google: a connector with no allowed domain refuses everyone");
  ok(providerSignInRefusal("https://idp.example.com", [], {}) === null, "other providers are not affected");

  const login = read("server/ssoLogin.ts");
  const verify = login.slice(login.indexOf("function makeOidcVerify"), login.indexOf("function makeOidcVerify") + 6000);
  ok(/const emailVerified = effectiveEmailVerified\(cfg\.issuerUrl, claims\);/.test(verify), "the OIDC sign-in computes the e-mail's verification through the provider rule");
  ok(/if \(email && emailVerified === false\)/.test(verify) && /if \(emailVerified !== true\)/.test(verify), "…and uses it for both the refusal and the link-by-e-mail check");
  ok(!/claims\.email_verified\s*[!=]==/.test(verify), "…with no raw claims.email_verified comparison left beside it");
  ok(/providerSignInRefusal\(cfg\.issuerUrl, cfg\.allowedEmailDomains \?\? \[\], claims\)/.test(verify), "the OIDC sign-in applies the provider refusal (Google's hd)");
}

console.log("\n4. the redirect URI the wizard shows is the one the server uses");
if (requireLiveDb("SSO connector creation")) {
  const express = (await import("express")).default;
  const { createSsoConfigRouter } = await import("../server/ssoConfig");
  const tenant = `sso-gate-${randomUUID().slice(0, 8)}`;
  const pass = (_q: any, _s: any, n: any) => n();
  const app = express();
  app.use(express.json());
  app.use("/api/sso-configs", createSsoConfigRouter({
    isAuthenticated: (req: any, _res, next) => { req.user = { id: "gate-admin", role: "admin", tenantId: tenant }; next(); },
    enforceTenantIsolation: (req: any, _res, next) => { req.tenantId = tenant; next(); },
    requireAdmin: pass, apiLimiter: pass,
  }));
  const server = app.listen(0);
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}/api/sso-configs`;
  const call = async (method: string, path: string, body?: unknown) => {
    const r = await fetch(base + path, { method, headers: { "content-type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body) });
    return { status: r.status, json: await r.json().catch(() => null) as any };
  };
  try {
    const chosen = randomUUID();
    const created = await call("POST", "", {
      id: chosen, protocol: "saml", enabled: false, displayName: "SSO",
      callbackUrl: "https://siem.example.com",
      entryPoint: "https://idp.example.com/sso", issuer: `https://siem.example.com/api/auth/sso/${chosen}/metadata`,
      idpCert: (await import("node:child_process")).execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "/dev/null", "-subj", "/CN=gate-idp", "-days", "2", "-outform", "PEM"], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }),
    });
    ok(created.status === 201, `a connector is created with the id the wizard chose (${created.status} ${created.json?.message ?? ""} ${(created.json?.errors ?? []).join("; ")})`);
    ok(created.json?.config?.id === chosen, "…the stored row carries that id");
    ok(created.json?.config?.endpoints?.callbackUrl === `https://siem.example.com/api/auth/sso/${chosen}/callback`,
      `…so the redirect URI shown before saving is the one the server uses (${created.json?.config?.endpoints?.callbackUrl})`);
    const plain = await call("POST", "", {
      protocol: "oidc", enabled: false, issuerUrl: "https://idp.example.com", clientId: "c", clientSecret: "s",
      scopes: ["openid", "email", "profile"],
    });
    ok(plain.status === 201 && /^[0-9a-f-]{36}$/.test(plain.json?.config?.id ?? ""), `…and one created without an id still gets its own (${plain.status} ${plain.json?.config?.id ?? (plain.json?.errors ?? []).join("; ")})`);
    const bad = await call("POST", "", { id: "not-a-uuid", protocol: "oidc" });
    ok(bad.status === 400 && /UUID/.test(bad.json?.message ?? ""), "an id that is not a UUID is refused");
    const list = await call("GET", "");
    ok(list.status === 200 && "publicOrigin" in (list.json ?? {}), "the list tells the wizard which origin a new connector's redirect URI uses");
    ok((list.json?.configs ?? []).some((c: any) => c.id === chosen), "…and lists the new connector");
    const del = await call("DELETE", `/${chosen}`);
    ok(del.status === 200, "the test connector is removed again");
  } finally {
    server.close();
    // Whatever the assertions found, leave nothing behind for the throwaway tenant.
    const { pool } = await import("../server/db");
    await pool.query("DELETE FROM sso_configs WHERE tenant_id = $1", [tenant]).catch(() => undefined);
    await pool.end().catch(() => undefined);
  }
}

console.log("\n5. the page and the login screen use it");
{
  const page = read("client/src/pages/sso-config.tsx");
  ok(/from "@shared\/ssoProviders"/.test(page) && /SSO_CONNECTORS\.map\(/.test(page), "the SSO page offers the connectors from shared/ssoProviders.ts");
  ok(/send\("\/api\/sso-configs", "POST", \{ id, protocol: connector\.protocol/.test(page), "…creates a connector through /api/sso-configs with the id whose redirect URI it showed");
  ok(/`\$\{origin\}\/api\/auth\/sso\/\$\{id\}\/callback`/.test(page), "…and builds that redirect URI from the same id");
  ok(!/SAML configuration is read from environment variables/.test(page) && !/Set environment variables and restart the server/.test(page),
    "the page no longer says SSO is configured through environment variables and a restart");
  ok(/<ScimCard \/>/.test(page) && /"\/api\/scim\/status"/.test(page), "the page sets up SCIM provisioning (the cloud replacement for an LDAP sync)");

  const loginPage = read("client/src/pages/login.tsx");
  const buttons = read("client/src/components/SsoSignInButtons.tsx");
  ok(/<SsoSignInButtons \/>/.test(loginPage), "the login page shows the sign-in buttons");
  ok(/fetch\("\/api\/auth\/sso\/providers"/.test(buttons) && /Sign in with \{p\.displayName\}/.test(buttons), "…one per connector the organisation turned on, from /api/auth/sso/providers");
  ok(/ssoErrorMessage\(/.test(loginPage) && /case "sso_failed":/.test(buttons), "…and a failed SSO round trip (?error=sso_failed) is explained, not a blank form");
  const scim = read("server/scimRoutes.ts");
  ok(/app\.get\("\/api\/scim\/status", apiLimiter, isAuthenticated, enforceTenantIsolation, requireAdmin, denyApiKeyAuth,/.test(scim),
    "the SCIM status route is admin-only, like the token routes beside it");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} sso-connectors: ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:\n  - " + failures.join("\n  - ")); process.exit(1); }
