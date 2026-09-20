/**
 * Upstream (identity-provider) MFA assurance: what a federated login may
 * claim to have proven, and where that claim is allowed to come from.
 *
 * Audit H-01: SSO completion stored the tenant MFA flag but never looked at
 * what the IdP had actually done — a password-only SAML/OIDC login got the
 * same session as one behind a hardware key. server/sessionAssurance.ts now
 * classifies the SIGNED claims (OIDC `amr`/`acr`) or assertion (SAML
 * AuthnContextClassRef, plus ADFS's authnmethodsreferences attribute) into a
 * verdict the verify attaches to the principal, and completeSsoLogin stamps
 * `session.mfaVerified` from that verdict and nothing else.
 *
 * Pinned here, DB-free:
 *   • password-only contexts are never satisfied (`amr:["pwd"]`,
 *     PasswordProtectedTransport, Kerberos, unspecified, "MFA if possible");
 *   • a second factor is (`otp`, `mfa`, `hwk`, `fido`, TimeSyncToken, X509,
 *     multipleauthn — via node-saml's parsed shape AND the raw XML fallback);
 *   • SSO_ACCEPT_UPSTREAM_MFA=false makes every federated login unsatisfied;
 *   • by source: completeSsoLogin's ONLY `mfaVerified = true` sits inside
 *     `if (upstreamMfa?.satisfied === true)` where upstreamMfa is the
 *     principal's assurance, and each verify attaches the classifier's output.
 *
 * RED-PROOF: add "pwd" to OIDC_AMR_MFA_VALUES and the first case goes red;
 * remove the `satisfied === true` guard in completeSsoLogin and the source
 * pin goes red.
 *
 * Usage: npx tsx tests/sso-upstream-mfa-assurance.test.ts
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  classifyOidcClaims, classifySamlProfile, assuranceForOidcClaims, assuranceForSamlProfile,
  upstreamMfaAccepted, samlAuthnContextClassRefs, OIDC_AMR_MFA_VALUES, SAML_AUTHN_CONTEXT_MFA_CLASSES,
} from "../server/sessionAssurance";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const ok = (c: any, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };
const read = (rel: string) => readFileSync(join(ROOT, rel), "utf8");

console.log("\n=== OIDC amr / acr ===");
{
  const sat = (c: any) => classifyOidcClaims(c).satisfied;
  ok(sat({ amr: ["pwd"] }) === false, `amr ["pwd"] alone is NOT satisfied`);
  ok(sat({ amr: ["pwd", "otp"] }) === true, `amr ["pwd","otp"] is satisfied`);
  ok(sat({ amr: ["mfa"] }) === true, `amr ["mfa"] is satisfied`);
  ok(sat({ amr: ["pwd", "fido"] }) === true, `amr ["pwd","fido"] (Entra ID security key) is satisfied`);
  ok(sat({ amr: ["hwk"] }) === true && sat({ amr: ["swk"] }) === true && sat({ amr: ["sc"] }) === true, "hwk / swk / sc are satisfied");
  ok(sat({ amr: "pwd mfa" }) === true, "a space-separated amr string is read too");
  ok(sat({ amr: ["sms"] }) === false && sat({ amr: ["tel"] }) === false, "sms / tel are not accepted as a second factor");
  ok(sat({ amr: ["pin"] }) === false && sat({ amr: ["user", "pwd"] }) === false && sat({ amr: ["kba", "pwd"] }) === false, "pin / user / kba do not count");
  ok(sat({ amr: ["wia"] }) === false, "wia (Windows integrated / Kerberos) is a password");
  ok(sat({ acr: "urn:okta:loa:2fa:any" }) === true, "acr urn:okta:loa:2fa:any is satisfied");
  ok(sat({ acr: "urn:okta:loa:2fa:any:ifpossible" }) === false, `acr "…:ifpossible" is NOT satisfied (it does not assert MFA happened)`);
  ok(sat({ acr: "http://schemas.openid.net/pape/policies/2007/06/multi-factor" }) === true, "PAPE multi-factor acr is satisfied");
  ok(sat({ acr: "phrh" }) === true && sat({ acr: "1" }) === false && sat({ acr: "0" }) === false, `acr phrh yes; acr "1"/"0" no`);
  ok(sat({}) === false && sat(null) === false && sat({ amr: [] }) === false, "no claims → not satisfied");
  ok(classifyOidcClaims({ amr: ["pwd", "otp"] }).method === "oidc-amr" && classifyOidcClaims({ acr: "phr" }).method === "oidc-acr", "the verdict names its source");
  ok(!OIDC_AMR_MFA_VALUES.has("pwd") && !OIDC_AMR_MFA_VALUES.has("sms"), "the amr vocabulary itself excludes pwd and sms");
}

console.log("\n=== SAML AuthnContextClassRef ===");
{
  const AC = (c: string) => `urn:oasis:names:tc:SAML:2.0:ac:classes:${c}`;
  // node-saml's own parse: xml2js with explicitArray + explicitCharkey, prefixes stripped.
  const parsed = (...refs: string[]) => ({
    getAssertion: () => ({ Assertion: { AuthnStatement: [{ AuthnContext: [{ AuthnContextClassRef: refs.map((r) => ({ _: r })) }] }] } }),
  });
  const sat = (p: any) => classifySamlProfile(p).satisfied;
  ok(sat(parsed(AC("PasswordProtectedTransport"))) === false, "PasswordProtectedTransport is NOT satisfied");
  ok(sat(parsed(AC("Password"))) === false && sat(parsed(AC("unspecified"))) === false && sat(parsed(AC("Kerberos"))) === false, "Password / unspecified / Kerberos are not satisfied");
  ok(sat(parsed(AC("TimeSyncToken"))) === true, "TimeSyncToken is satisfied");
  ok(sat(parsed(AC("X509"))) === true && sat(parsed(AC("SmartcardPKI"))) === true && sat(parsed(AC("Smartcard"))) === true, "X509 / SmartcardPKI / Smartcard are satisfied");
  ok(sat(parsed(AC("MobileTwoFactorContract"))) === true && sat(parsed(AC("MobileTwoFactorUnregistered"))) === true, "MobileTwoFactor* are satisfied");
  ok(sat(parsed("http://schemas.microsoft.com/claims/multipleauthn")) === true, "Microsoft multipleauthn as the class ref is satisfied");
  ok(sat(parsed(AC("PasswordProtectedTransport"), AC("TimeSyncToken"))) === true, "any satisfying statement among several counts");
  ok(sat({}) === false && sat(null) === false, "no assertion → not satisfied");

  // Raw-XML fallback: the parsed shape is a detail of the library's parser.
  const xml = (ref: string) => `<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_a1"><saml:AuthnStatement AuthnInstant="2026-09-20T00:00:00Z"><saml:AuthnContext><saml:AuthnContextClassRef>${ref}</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement></saml:Assertion>`;
  ok(sat({ getAssertionXml: () => xml(AC("TimeSyncToken")) }) === true, "raw assertion XML fallback: TimeSyncToken is satisfied");
  ok(sat({ getAssertionXml: () => xml(AC("PasswordProtectedTransport")) }) === false, "raw assertion XML fallback: PasswordProtectedTransport is not");
  const refs = samlAuthnContextClassRefs({ getAssertion: () => ({ Assertion: { AuthnStatement: [{ AuthnContext: [{ AuthnContextClassRef: [AC("X509")] }] }] } }) });
  ok(refs.length === 1 && refs[0] === AC("X509"), "a plain-string AuthnContextClassRef (no charkey) is read as well");

  // ADFS / Entra ID often report MFA in the authnmethodsreferences attribute instead.
  const adfs = {
    ...parsed(AC("PasswordProtectedTransport")),
    "http://schemas.microsoft.com/claims/authnmethodsreferences": [
      "http://schemas.microsoft.com/ws/2008/06/identity/authenticationmethod/password",
      "http://schemas.microsoft.com/claims/multipleauthn",
    ],
  };
  ok(sat(adfs) === true && classifySamlProfile(adfs).method === "saml-authnmethods", "ADFS authnmethodsreferences carrying multipleauthn is satisfied");
  const adfsPwd = { ...parsed(AC("PasswordProtectedTransport")), "http://schemas.microsoft.com/claims/authnmethodsreferences": "http://schemas.microsoft.com/ws/2008/06/identity/authenticationmethod/password" };
  ok(sat(adfsPwd) === false, "…and the same attribute naming only the password is not");
  ok(!SAML_AUTHN_CONTEXT_MFA_CLASSES.has(AC("PasswordProtectedTransport")) && !SAML_AUTHN_CONTEXT_MFA_CLASSES.has(AC("Kerberos")), "the SAML vocabulary itself excludes the password classes");
}

console.log("\n=== SSO_ACCEPT_UPSTREAM_MFA ===");
{
  const on = { SSO_ACCEPT_UPSTREAM_MFA: undefined } as any, off = { SSO_ACCEPT_UPSTREAM_MFA: "false" } as any;
  ok(upstreamMfaAccepted(on) === true && upstreamMfaAccepted({ SSO_ACCEPT_UPSTREAM_MFA: "true" } as any) === true, "defaults on");
  ok(upstreamMfaAccepted(off) === false && upstreamMfaAccepted({ SSO_ACCEPT_UPSTREAM_MFA: " FALSE " } as any) === false, `"false" turns it off`);
  ok(assuranceForOidcClaims({ amr: ["mfa"] }, on).satisfied === true, "on: an IdP-asserted MFA is believed");
  const offOidc = assuranceForOidcClaims({ amr: ["mfa"] }, off);
  ok(offOidc.satisfied === false && offOidc.method === "disabled", "off: the same claim is NOT satisfied (every federated login steps up)");
  const saml = { getAssertion: () => ({ Assertion: { AuthnStatement: [{ AuthnContext: [{ AuthnContextClassRef: [{ _: "urn:oasis:names:tc:SAML:2.0:ac:classes:TimeSyncToken" }] }] }] } }) };
  ok(assuranceForSamlProfile(saml, on).satisfied === true && assuranceForSamlProfile(saml, off).satisfied === false, "same for SAML");
}

console.log("\n=== source: the verdict reaches the session from the classifier only ===");
{
  const sso = read("server/ssoLogin.ts").replace(/\/\/[^\n]*/g, "");
  const stamps = sso.match(/mfaVerified = true/g) ?? [];
  ok(stamps.length === 1, `ssoLogin.ts stamps mfaVerified exactly once (${stamps.length})`);
  ok(/const upstreamMfa[^=]*=\s*user\.mfaAssurance;\s*if \(upstreamMfa\?\.satisfied === true\) \{\s*req\.session\.mfaVerified = true;/.test(sso),
    "completeSsoLogin stamps it only inside `if (upstreamMfa?.satisfied === true)` where upstreamMfa is the principal's assurance");
  ok(/shapePrincipal\(row, cfg, assuranceForOidcClaims\(claims\)\)/.test(sso), "the per-tenant OIDC verify attaches assuranceForOidcClaims(claims) to the principal");
  const saml = read("server/samlAuth.ts").replace(/\/\/[^\n]*/g, "");
  ok(/const mfaAssurance = assuranceForSamlProfile\(profile\);[\s\S]{0,400}?mfaAssurance,\s*tenantMfaRequired,\s*\}\)/.test(saml), "the SAML verify attaches assuranceForSamlProfile(profile) (and the tenant policy) to the principal");
  const auth = read("server/auth.ts").replace(/\/\/[^\n]*/g, "");
  ok(/user\.mfaAssurance = assuranceForOidcClaims\(claims\);/.test(auth), "the env OIDC verify attaches assuranceForOidcClaims(claims) to the principal");
  const ass = read("server/sessionAssurance.ts").replace(/\/\/[^\n]*/g, "");
  ok(/if \(!upstreamMfaAccepted\(env\)\) return \{ satisfied: false, method: "disabled" \};/.test(ass), "both classifier entry points consult SSO_ACCEPT_UPSTREAM_MFA before believing the IdP");
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
