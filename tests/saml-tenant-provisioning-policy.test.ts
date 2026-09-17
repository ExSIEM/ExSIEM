/**
 * Per-tenant SAML must enforce the tenant's admin-saved provisioning policy.
 *
 * The DB-backed strategy path (ensureTenantSamlStrategy, wired from
 * routes.ts) used to vary ONLY the transport options and email claim — the
 * verify callback then provisioned every JIT user into SAML_DEFAULT_TENANT_ID
 * (or tenantId NULL), ignored the allowedEmailDomains control that
 * validateSsoConfig requires when JIT is on, and would link a login from
 * tenant B's IdP onto a same-email SSO account owned by tenant A.
 *
 * Also pins: the change-password "revoke my other sessions" DELETE matches the
 * real passport session shape (serializeUser stores the whole user object, so
 * the id lives at sess->'passport'->'user'->>'id'; the bare ->>'user' compare
 * matched nothing).
 *
 * Source-invariant. Usage: npx tsx tests/saml-tenant-provisioning-policy.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
import { readRouteSource } from "./_route-source";
const __dirname = dirname(fileURLToPath(import.meta.url));
const read = (p: string) => readFileSync(join(__dirname, "..", p), "utf8");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const saml = read("server/samlAuth.ts");
const routes = readRouteSource();

console.log("\n=== the policy reaches the strategy ===");
ok(/provisioning\?: SsoConfig/.test(saml),
  "registerSamlStrategy accepts the tenant's SSO config as provisioning policy");
ok(/ensureTenantSamlStrategy\(\s*tenantId: string,\s*config: Record<string, unknown>,\s*emailClaim\?: string,\s*provisioning\?: SsoConfig,/.test(saml),
  "ensureTenantSamlStrategy threads the policy through");
ok(/__policy: provisioning \? \[/.test(saml),
  "…and the policy is part of the rebuild fingerprint, so an admin edit takes effect without a restart");
ok(/samlClaim\(cfg, "email"\),[\s\S]{0,400}cfg,\s*\)/.test(routes),
  "routes.ts passes the full config row into ensureTenantSamlStrategy");

console.log("\n=== the callback enforces it ===");
ok((saml.match(/isEmailDomainAllowed\(provisioning, email\)/g) || []).length >= 2,
  "the email-domain allowlist is enforced in BOTH verify callbacks (SP- and IdP-initiated)");
ok((saml.match(/tenantId !== provisioning\.tenantId/g) || []).length >= 2,
  "a same-email account owned by a DIFFERENT tenant is refused in both callbacks");
ok(/!provisioning\.jitProvisioning/.test(saml),
  "JIT provisioning honors the tenant's jitProvisioning toggle");
ok(/resolveProvisionedRole\(provisioning, profile\[samlClaim\(provisioning, "groups"\)\]\)/.test(saml),
  "the JIT role comes from resolveProvisionedRole (clamped default / admin-configured group map)");
ok(/tenantId = provisioning\.tenantId/.test(saml),
  "JIT users land in the RESOLVED tenant, not SAML_DEFAULT_TENANT_ID");
ok(/SAML_DEFAULT_TENANT_ID \|\| undefined/.test(saml),
  "…while the env strategy keeps its historical behavior");

console.log("\n=== change-password revokes real passport sessions ===");
const local = read("server/localAuth.ts");
ok(/sess->'passport'->'user'->>'id' = \$\{userId\}/.test(local),
  "the revocation DELETE matches the serialized-object passport shape");

console.log(`\n=== saml-tenant-provisioning-policy: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("FAILURES"); process.exit(1); }
