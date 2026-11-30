/**
 * Enterprise MFA/SSO provider setup buttons are wired to the real configuration surface
 * (FEAT-002 Okta, FEAT-003 Duo, FEAT-004 Azure AD).
 *
 * The 2.550.0 audit flagged the Access page's "Configure Okta / Duo / Azure AD" buttons
 * as disabled controls advertising unavailable integrations. Okta, Azure AD/Entra, and
 * Duo all federate into ExSIEM as SAML identity providers, so their setup IS the
 * existing /sso-config surface (the audit itself recommends "wire to the existing SSO
 * configuration surface" for Azure AD). The three buttons now navigate to
 * /sso-config?provider=<x>, which opens that provider's sign-in connector setup
 * (shared/ssoProviders.ts) — a real, functional path, not a dead button.
 *
 * Source-invariant over roles.tsx (the wired buttons) + sso-config.tsx (the
 * provider hint that opens the matching connector wizard).
 *
 * Usage: npx tsx tests/enterprise-mfa-provider-wiring.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const PAGES = join(__dirname, "..", "client", "src", "pages");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const roles = readFileSync(join(PAGES, "roles.tsx"), "utf8");
const sso = readFileSync(join(PAGES, "sso-config.tsx"), "utf8");

console.log("The three Configure buttons open the real SSO surface with a provider hint:");
for (const p of ["okta", "duo", "azure"]) {
  ok(new RegExp(`onClick=\\{\\(\\) => setLocation\\('/sso-config\\?provider=${p}'\\)\\}[\\s\\S]{0,60}button-configure-${p}`).test(roles),
    `Configure ${p} navigates to /sso-config?provider=${p}`);
  ok(!new RegExp(`data-testid="button-configure-${p}"[^>]*disabled`).test(roles) &&
     !new RegExp(`disabled[^>]*data-testid="button-configure-${p}"`).test(roles),
    `Configure ${p} is no longer a disabled dead button`);
}
ok(!/integration setup is not yet available/.test(roles),
  "the 'integration setup is not yet available' placeholder titles are gone");

console.log("\n/sso-config opens that provider's own connector setup:");
// Since the sign-in connectors (shared/ssoProviders.ts) the hint does more than
// show a note over generic settings: it opens the wizard for that provider, with
// its own steps, fields and redirect URI.
const providers = readFileSync(join(__dirname, "..", "shared", "ssoProviders.ts"), "utf8");
ok(/const providerParam = \(typeof window !== "undefined" \? new URLSearchParams\(window\.location\.search\)\.get\("provider"\)/.test(sso),
  "sso-config reads the ?provider= hint");
const hints = /const PROVIDER_HINTS: Record<string, SsoConnectorId> = \{([\s\S]*?)\n\};/.exec(sso)?.[1] ?? "";
for (const [p, connector] of [["okta", "okta"], ["azure", "microsoft"], ["duo", "oidc"]] as const) {
  ok(new RegExp(`\\b${p}: "${connector}"`).test(hints), `?provider=${p} maps to the ${connector} connector`);
  ok(new RegExp(`id: "${connector}",`).test(providers), `…which exists in shared/ssoProviders.ts`);
}
ok(/const hinted = PROVIDER_HINTS\[providerParam\.toLowerCase\(\)\];[\s\S]{0,80}setWizard\(hinted\)/.test(sso),
  "the hint opens that connector's setup wizard");
ok(/data-testid=\{`connector-wizard-\$\{connector\.id\}`\}/.test(sso),
  "the wizard is testable per provider");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
