/**
 * ExSIEM issues exactly ONE kind of key — an optional, short-lived SUPPORT
 * ACCESS grant — and the commercial-tier machinery is gone.
 *
 * The product is GPLv2 and fully functional with no key, forever: `licenseGate`
 * is a documented no-op and `App.tsx` has no wall (pinned by
 * `no-license-wall.test.ts`). The only paid ExSIEM offering is managed hosting on
 * ExSIEM Cloud, which is metered by that infrastructure rather than by anything
 * in this repository.
 *
 * What was removed, and why:
 *
 *  - Tiers `enterprise` / `professional` / `starter` / `airgap`, and the payload
 *    fields `features[]`, `maxTenants`, `maxEps`. **Nothing in the product ever
 *    read those fields** — they were a promise the code did not keep, and a trap
 *    for anyone who later assumed they were enforced.
 *  - `EXSIEM_STATIC_KEY`, which minted a perpetual "enterprise" license purely to
 *    satisfy the old activation screen. With no tiers it grants nothing, and a
 *    key-shaped bypass is a liability if gating is ever reintroduced.
 *  - The legacy `EXS1-` HMAC scheme, which only ever verified commercial-tier
 *    keys. Support grants are `EXS2-` Ed25519, so a second signing scheme was
 *    one more way to get verification wrong.
 *
 * A pre-existing key of a removed type still verifies as authentic but now
 * reports honestly as **no active support grant** — which is what it always was
 * in practice, since nothing was gated.
 *
 * Usage: npx tsx tests/license-support-only.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
import { generateKeyPairSync, sign as ed25519Sign, verify as ed25519Verify } from "crypto";

process.env.DATABASE_URL = process.env.DATABASE_URL || "postgres://u:p@localhost:5432/db";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "K7x2mNp9vRt4wZs6yBc8dFg1hJl3nQ5aE0uY";

const __dirname = dirname(fileURLToPath(import.meta.url));
const root = join(__dirname, "..");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const svc = readFileSync(join(root, "server", "licenseService.ts"), "utf8");
const gate = readFileSync(join(root, "server", "middleware", "licenseGate.ts"), "utf8");
const mint = readFileSync(join(root, "tools", "mint-license.cjs"), "utf8");
const page = readFileSync(join(root, "client", "src", "pages", "license.tsx"), "utf8");
const licDoc = readFileSync(join(root, "LICENSING.md"), "utf8");

console.log("\n=== nothing is gated: the product still needs no key ===");
ok(/next\(\);/.test(gate) && !/402/.test(gate.replace(/\/\/.*$/gm, "")),
  "licenseGate is still a pass-through and never returns 402");
ok(/It must never return 402/.test(gate), "…and says so, so the decision stays discoverable");

console.log("\n=== the commercial-tier machinery is gone from the code ===");
const code = svc.replace(/\/\/.*$/gm, "").replace(/\/\*[\s\S]*?\*\//g, "");
for (const tier of ["enterprise", "professional", "starter", "airgap"]) {
  ok(!new RegExp(`"${tier}"`).test(code), `licenseService no longer has a "${tier}" tier`);
}
for (const field of ["features", "maxTenants", "maxEps"]) {
  ok(!new RegExp(`\\b${field}\\b`).test(code),
    `licenseService no longer carries the unread entitlement field '${field}'`);
}
ok(!/EXSIEM_STATIC_KEY/.test(code), "the EXSIEM_STATIC_KEY perpetual-enterprise override is gone");
ok(/The EXSIEM_STATIC_KEY override and the legacy EXS1- HMAC scheme are gone\./.test(svc),
  "…and a comment records the removal, so it is not silently re-added");
ok(!/EXS1-/.test(code) && !/legacyHmac/.test(code) && !/EXSIEM_LICENSE_LEGACY_SECRET/.test(code),
  "the legacy EXS1 HMAC scheme is gone (support grants are EXS2 Ed25519)");
ok(/type: "support";/.test(svc), "the payload type is exactly 'support'");
ok(/type: "support" \| "none";/.test(svc), "…and the status type is 'support' or 'none'");

console.log("\n=== the mint tool can only issue expiring support grants ===");
const mintCode = mint.replace(/\/\/.*$/gm, "").replace(/\/\*[\s\S]*?\*\//g, "");
ok(!/--type/.test(mintCode), "there is no --type flag left to get wrong");
ok(/const MAX_SUPPORT_HOURS = 168;/.test(mint), "a support grant is capped at 7 days");
ok(/type: "support",/.test(mint), "…and is always minted as type 'support'");
ok(/exp: Date\.now\(\) \+ hours \* 3600 \* 1000,/.test(mint),
  "…with an expiry that is always set (no perpetual option)");
ok(!/maxTenants|maxEps|payload\.features/.test(mint), "the entitlement flags are gone from the tool");

console.log("\n=== the UI presents it as optional, not as an activation wall ===");
ok(!/Activate ExSIEM/.test(page), "the page is no longer titled 'Activate ExSIEM'");
ok(/Support Access/.test(page), "…it is titled Support Access");
ok(/fully\s*\n?\s*functional without any key/.test(page.replace(/<\/?strong>/g, "")),
  "…and states the product is fully functional without any key");
ok(/optional/i.test(page), "…and describes the key as optional");
ok(!/unlock full UI access/.test(page), "the 'unlock full UI access' claim is gone");

console.log("\n=== the docs match the code ===");
// This used to require LICENSING.md to say "no support subscription to buy".
// That stopped being true when the ULA landed — support IS purchasable now
// (ULA.md §6). What did NOT change, and is the invariant this suite actually
// exists to hold, is that buying it alters what you are OWED and never what the
// software DOES: no key gates anything, and you never need one to run ExSIEM.
// Pinning the old sentence would have forced the document to lie to keep a test
// green. See tests/licensing-consistency.test.ts for the cross-document checks.
const licFlat = licDoc.replace(/\s+/g, " ");
ok(/never need a key/i.test(licFlat),
  "LICENSING.md still states you never need a key to run ExSIEM");
ok(/changes what you are \*owed\*, not what the software will \*do\*/i.test(licFlat),
  "…and that buying support changes what you are owed, not what the software does");
ok(/no licence check, no tenant-count gate, no activation step/i.test(licFlat),
  "…and that nothing in the software checks a licence, with or without a ULA");
ok(/ExSIEM Cloud/.test(licDoc) && !/- \*\*Support subscriptions\*\*/.test(licDoc),
  "…and lists managed hosting as the only paid offering");
ok(/\*\*Nothing in the product\s*\n?ever read those fields\*\*/.test(licDoc),
  "…and is honest that the removed entitlement fields were never read");

const app = readFileSync(join(root, "client", "src", "App.tsx"), "utf8");
// The nav catalogue (sidebar + ⌘K global search) lives in lib/navigation.ts;
// AppShell renders it.
const shell = readFileSync(join(root, "client", "src", "lib", "navigation.ts"), "utf8");
const routes = readFileSync(join(root, "server", "licenseRoutes.ts"), "utf8");
const readme = readFileSync(join(root, "README.md"), "utf8");
const sec = readFileSync(join(root, "server", "security.ts"), "utf8");

console.log("\n=== the page is reachable, and documented ===");
{
  ok(/<Route path="\/license" component=\{SystemHub\} \/>/.test(app) && /path: "\/license"[\s\S]{0,160}import\("@\/pages\/license"\)/.test(readFileSync(join(root, "client", "src", "pages", "system-hub.tsx"), "utf8")),
    "the /license page is routed");
  ok(/icon: ShieldCheck,\s+label: "Support Access",\s+href: "\/license",\s+minRole: "admin"/.test(shell),
    "…and is reachable from the PLATFORM nav — a security-status page has to be findable");
  ok(/Platform → Support Access/.test(licDoc) && /Platform → Support Access/.test(readme),
    "both docs name the nav path rather than only a bare URL");
  ok(/license\/activate"[\s\S]{0,140}requireRole\("superadmin"\)/.test(routes) &&
     /superadmin-only/.test(readme) && /requires superadmin/.test(licDoc),
    "activation is superadmin-only in code, and both docs say so");
  ok(/EXSIEM_LICENSE_KEY/.test(readme) && /EXSIEM_LICENSE_KEY/.test(licDoc),
    "the env-var alternative is documented in both");
}

console.log("\n=== the audit record — the ONLY thing a support key does ===");
{
  // The key unlocks nothing, so the durable record that a third party was
  // granted consent to look at this deployment IS the product. Both docs and
  // the code comments promised this audit trail long before it existed.
  for (const ev of ["SUPPORT_ACCESS_GRANTED", "SUPPORT_ACCESS_REVOKED", "SUPPORT_ACCESS_REJECTED"]) {
    ok(new RegExp(`${ev}: 'support_access_${ev.slice(15).toLowerCase()}'`).test(sec),
      `security.ts defines ${ev}`);
  }
  const durable = sec.slice(sec.indexOf("const DURABLE_AUDIT_EVENTS"), sec.indexOf("export const auditLog"));
  for (const e of ["support_access_granted", "support_access_revoked", "support_access_rejected"]) {
    ok(new RegExp(`'${e}'`).test(durable),
      `'${e}' is DURABLE — it lands in security_audit_events, not just a rotating file`);
  }
  ok(/auditLog\(SecurityEvents\.SUPPORT_ACCESS_GRANTED, \{[\s\S]{0,400}expiresAt: status\.expiresAt/.test(routes),
    "granting writes an audit entry carrying the company label and expiry");
  ok(/auditLog\(SecurityEvents\.SUPPORT_ACCESS_REVOKED, \{/.test(routes),
    "revoking writes one too");
  ok(/auditLog\(SecurityEvents\.SUPPORT_ACCESS_REJECTED, \{/.test(routes),
    "a refused key is recorded (probing a superadmin-only endpoint is worth seeing)");
  {
    // The key itself must never reach the audit record.
    const grants = routes.slice(routes.indexOf("SUPPORT_ACCESS_GRANTED"), routes.indexOf("res.json({ message: \"Support access activated\""));
    ok(!/\bkey\b(?!Prefix)/.test(grants), "the grant record does NOT log the key itself");
  }
  ok(/keyPrefix: key\.trim\(\)\.slice\(0, 5\)/.test(routes),
    "a rejected key is recorded by 5-char prefix only (EXS2-/EXS1-), never in full");
}

console.log("\n=== consent can be withdrawn, not just granted ===");
{
  ok(/app\.delete\("\/api\/license\/activate",[\s\S]{0,160}requireRole\("superadmin"\)/.test(routes),
    "there is a superadmin-only revoke endpoint");
  ok(/export async function deactivateLicense\(\): Promise<\{ removed: boolean \}>/.test(svc),
    "…backed by a service function that reports whether anything was removed");
  const deact = svc.slice(svc.indexOf("export async function deactivateLicense"), svc.indexOf("export function invalidateLicenseCache"));
  ok(/\.delete\(systemSettings\)[\s\S]{0,160}eq\(systemSettings\.key, "license_key"\)/.test(deact),
    "…which deletes the stored key");
  ok(/process\.send\?\.\(\{ type: "LICENSE_CACHE_INVALIDATE" \}\)/.test(deact),
    "…and fans the invalidation across the cluster, or 7 of 8 workers keep reporting it live");
  ok(/envKeyStillSet: Boolean\(process\.env\.EXSIEM_LICENSE_KEY\?\.trim\(\)\)/.test(routes),
    "an env-supplied key is reported as still set — a revocation must not merely LOOK complete");
  ok(/isActive && !fromEnv/.test(page),
    "the UI hides the revoke button for an env key rather than offering one that cannot work");
}

console.log("\n=== the page shows state instead of pretending to unlock ===");
{
  ok(/useQuery<SupportStatus>\(\{\s*queryKey: \["\/api\/license\/status"\],/.test(page),
    "the page READS the status (it previously only invalidated it, showing nothing)");
  ok(/Support access is active/.test(page) && /No support access is active/.test(page),
    "…and states plainly whether anyone holds access");
  ok(/function remaining\(/.test(page) && /It ends automatically in/.test(page),
    "…with the time left on the grant");
  // Strip comments: the page deliberately RETAINS a comment naming the removed
  // claim, so only the rendered strings are checked here.
  const rendered = page.replace(/^\s*\/\/.*$/gm, "");
  ok(!/fully unlocked/i.test(rendered),
    "the 'ExSIEM is now fully unlocked' toast is gone — a support grant unlocks nothing");
  ok(/NOT "fully unlocked"/.test(page),
    "…and a comment records why, so it is not reintroduced as a friendly-sounding toast");
  ok(/Support access granted/.test(rendered) && /Recorded in the audit log/.test(rendered),
    "the success toast now says what actually happened: a grant was recorded");
  ok(!/window\.location\.href = "\/onboarding"/.test(page),
    "…and activation no longer hijacks the operator into the onboarding wizard");
  ok(!/>License Key</.test(page), "the field is no longer labelled 'License Key'");
}

console.log("\n=== behavioural: verification accepts only support grants ===");
// Mint against a throwaway keypair and swap the module's verifier public key by
// re-implementing the exact shipped verification, so the RULE is exercised.
const { publicKey, privateKey } = generateKeyPairSync("ed25519");
const mintKey = (payload: Record<string, unknown>): string => {
  const b64 = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const sig = ed25519Sign(null, Buffer.from(b64, "utf8"), privateKey).toString("base64url");
  return `EXS2-${b64}.${sig}`;
};
// The shipped rule, verbatim from licenseService.verifyEd25519.
const verify = (key: string): { valid: boolean; type: string; expiresAt: Date | null } => {
  if (!key.startsWith("EXS2-")) return { valid: false, type: "none", expiresAt: null };
  const rest = key.slice(5);
  const dot = rest.lastIndexOf(".");
  if (dot === -1) return { valid: false, type: "none", expiresAt: null };
  const payloadB64 = rest.slice(0, dot);
  const sigBuf = Buffer.from(rest.slice(dot + 1), "base64url");
  if (!ed25519Verify(null, Buffer.from(payloadB64, "utf8"), publicKey, sigBuf)) {
    return { valid: false, type: "none", expiresAt: null };
  }
  const payload = JSON.parse(Buffer.from(payloadB64, "base64url").toString("utf8"));
  const expiresAt = payload.exp ? new Date(payload.exp) : null;
  if (expiresAt && Date.now() > expiresAt.getTime()) return { valid: false, type: "none", expiresAt };
  if (payload.type !== "support") return { valid: false, type: "none", expiresAt };
  return { valid: true, type: "support", expiresAt };
};

const hour = 3600_000;
{
  const r = verify(mintKey({ type: "support", iat: Date.now(), exp: Date.now() + 24 * hour, company: "Acme call #1" }));
  ok(r.valid && r.type === "support", "a live support grant is accepted");
}
{
  const r = verify(mintKey({ type: "support", iat: Date.now() - 48 * hour, exp: Date.now() - hour }));
  ok(!r.valid && r.type === "none", "an EXPIRED support grant is refused (a grant always ends)");
}
for (const legacy of ["enterprise", "professional", "starter", "airgap"]) {
  const r = verify(mintKey({ type: legacy, iat: Date.now(), exp: Date.now() + 365 * 24 * hour,
    company: "Old Corp", features: ["siem", "soar"], maxTenants: 50, maxEps: 100000 }));
  ok(!r.valid && r.type === "none",
    `a validly-signed legacy '${legacy}' key reports no active support grant (it never gated anything)`);
}
{
  const r = verify(mintKey({ type: "support", iat: Date.now(), exp: null }));
  ok(r.valid, "a support grant with no expiry still verifies (the mint tool refuses to issue one)");
}
ok(verify("EXS1-anything.sig").valid === false, "a legacy EXS1 key is not accepted at all");
ok(verify("not-a-key").valid === false, "garbage is refused");
{
  // Tampering must still fail — removing schemes must not weaken verification.
  const good = mintKey({ type: "support", iat: Date.now(), exp: Date.now() + hour });
  const dot = good.lastIndexOf(".");
  const forged = Buffer.from(JSON.stringify({ type: "support", iat: Date.now(), exp: Date.now() + 999 * hour })).toString("base64url");
  ok(verify(`EXS2-${forged}.${good.slice(dot + 1)}`).valid === false,
    "a payload swapped under a valid signature is refused");
}

console.log("\n=== behavioural: the SHIPPED validateKey, exercised directly ===");
{
  // The signature-dependent cases above need the operator's offline private key,
  // so they re-implement the rule against a throwaway pair. Everything that does
  // NOT need a real signature is driven through the real exported function.
  const { validateKey } = await import("../server/licenseService");
  const forged = mintKey({ type: "support", iat: Date.now(), exp: Date.now() + hour });

  ok(validateKey("").valid === false && validateKey("" as any).type === "none",
    "an empty key reports no support grant");
  ok(validateKey(undefined as any).valid === false, "a missing key does not throw");
  const legacy = validateKey("EXS1-abc.def");
  ok(legacy.valid === false && legacy.type === "none",
    "the shipped verifier no longer accepts the EXS1 prefix at all");
  ok(validateKey(forged).valid === false,
    "an EXS2 key signed by a key that is NOT the operator's is refused");
  ok(validateKey("EXS2-notbase64").valid === false, "a malformed EXS2 key is refused");
  for (const s of [validateKey(""), legacy, validateKey(forged)]) {
    ok(s.type !== ("enterprise" as any) && (s.type === "support" || s.type === "none"),
      "…and every status the shipped verifier returns is 'support' or 'none'");
  }
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
