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
ok(/There is \*\*no support subscription to buy\*\*/.test(licDoc),
  "LICENSING.md states there is no support subscription");
ok(/ExSIEM Cloud/.test(licDoc) && !/- \*\*Support subscriptions\*\*/.test(licDoc),
  "…and lists managed hosting as the only paid offering");
ok(/\*\*Nothing in the product\s*\n?ever read those fields\*\*/.test(licDoc),
  "…and is honest that the removed entitlement fields were never read");

console.log("\n=== the ONE place a key is entered is documented and reachable ===");
{
  // There is deliberately no sidebar link (a running deployment never needs the
  // page), so the route registration and the docs are the only way anyone finds
  // it. If the route is dropped, the documented URL silently 404s.
  const app = readFileSync(join(root, "client", "src", "App.tsx"), "utf8");
  const shell = readFileSync(join(root, "client", "src", "components", "AppShell.tsx"), "utf8");
  const routes = readFileSync(join(root, "server", "licenseRoutes.ts"), "utf8");
  const readme = readFileSync(join(root, "README.md"), "utf8");

  ok(/<Route path="\/license" component=\{LicensePage\} \/>/.test(app),
    "the /license page is routed (the docs send people straight to this URL)");
  ok(!/href: "\/license"/.test(shell),
    "…and there is no sidebar link, which is why the URL must be written down");
  ok(/\/license`? page[\s\S]{0,200}no sidebar link/.test(licDoc),
    "LICENSING.md gives the /license URL and says there is no sidebar link");
  ok(/`https:\/\/<your-host>\/license`/.test(readme) && /no sidebar link/.test(readme),
    "README gives the full URL and says the same");
  ok(/license\/activate"[\s\S]{0,120}requireRole\("superadmin"\)/.test(routes) &&
     /superadmin-only/.test(readme) && /requires superadmin/.test(licDoc),
    "activation is superadmin-only in code, and both docs say so");
  ok(/EXSIEM_LICENSE_KEY/.test(readme) && /EXSIEM_LICENSE_KEY/.test(licDoc),
    "the env-var alternative is documented in both");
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
