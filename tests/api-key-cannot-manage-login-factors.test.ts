/** ExSIEM — release regression test. */
/**
 * An API key cannot add or remove its owner's login factors.
 *
 * The API-key branch of isAuthenticated authenticates a key AS its owner, and
 * the write floor maps no rule onto /api/auth/passkeys/*, so an ingest key
 * scoped ["write:logs"] passed it (keyAllowsWriteToPath returns true there).
 * The MFA routes already refused a key (requireInteractiveSession); the
 * passkey routes did not. A leaked ingest key could therefore register an
 * attacker-held passkey on its owner's account — POST register/options, then
 * register/verify — and log in to the console as that owner with no password,
 * or DELETE the owner's own passkeys.
 *
 * Two halves:
 *   1. Source: every route that enrols or removes a factor (MFA and passkeys)
 *      carries the ONE shared guard from server/middleware/interactiveSession.ts.
 *   2. Live: against a real server, a write:logs key owned by an admin is
 *      refused 403 on register/options, register/verify and DELETE; the same
 *      user's interactive session still gets registration options.
 *
 * RED-PROOF: remove `passkeysNeedASession,` from the register/options route in
 * server/passkeys.ts — half 1 names the route and half 2 sees a 200 with a
 * challenge for the key.
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { requireLiveDb } from "./_require-live-db";
import { LiveServer } from "./_live-api-key-server";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n── 1. every factor-management route carries the shared guard ──");
const passkeys = readFileSync(join(ROOT, "server/passkeys.ts"), "utf8");
const routes = readFileSync(join(ROOT, "server/routes.ts"), "utf8");
const guard = readFileSync(join(ROOT, "server/middleware/interactiveSession.ts"), "utf8");
ok(/req\.authMethod === "api_key"[\s\S]{0,80}status\(403\)/.test(guard), "the shared guard refuses authMethod api_key with 403");

const MUST_GUARD: Array<[string, string, RegExp]> = [
  ["server/passkeys.ts", "POST /api/auth/passkeys/register/options", /app\.post\("\/api\/auth\/passkeys\/register\/options",([^]*?)async \(/],
  ["server/passkeys.ts", "POST /api/auth/passkeys/register/verify", /app\.post\("\/api\/auth\/passkeys\/register\/verify",([^]*?)async \(/],
  ["server/passkeys.ts", "DELETE /api/auth/passkeys/:id", /app\.delete\("\/api\/auth\/passkeys\/:id",([^]*?)async \(/],
];
for (const p of ["mfa-generate", "mfa-enable", "mfa-disable", "mfa-step-up", "mfa-backup-codes", "mfa-enterprise-setup"]) {
  MUST_GUARD.push(["server/routes.ts", `POST /api/auth/${p}`, new RegExp(`app\\.post\\('\\/api\\/auth\\/${p}',([^]*?)(?:async )?\\(req`)]);
}
for (const [file, label, re] of MUST_GUARD) {
  const src = file.endsWith("passkeys.ts") ? passkeys : routes;
  const m = re.exec(src);
  ok(m && /(passkeysNeedASession|requireInteractiveSession)/.test(m[1]), `${label} refuses an API key (${file})`);
}
ok(/const passkeysNeedASession = requireInteractiveSession\(/.test(passkeys) && /from "\.\/middleware\/interactiveSession"/.test(passkeys),
  "passkeys.ts uses the shared guard, not a copy");
ok(/const requireInteractiveSession = requireInteractiveSessionFor\(/.test(routes) && !/const requireInteractiveSession = \(req/.test(routes),
  "routes.ts (MFA) uses the shared guard, not a copy");

if (requireLiveDb("api-key-cannot-manage-login-factors (live half)")) {
  console.log("\n── 2. live: a write:logs key against the passkey routes ──");
  const srv = new LiveServer();
  try {
    ok(await srv.start({ WEBAUTHN_RP_ID: "127.0.0.1" }), "server boots");
    const t = await srv.tenant("lf");
    const admin = await srv.user("lf-admin", "admin", t);
    const key = await srv.key(admin.id, t, ["write:logs"], "admin");

    const opts = await srv.request("POST", "/api/auth/passkeys/register/options", { key }, {});
    ok(opts.status === 403 && !opts.json?.challenge, `a write:logs key is refused registration options (got ${opts.status})`);
    const ver = await srv.request("POST", "/api/auth/passkeys/register/verify", { key }, { credential: {}, name: "x" });
    ok(ver.status === 403, `…and registration verify (got ${ver.status})`);
    const del = await srv.request("DELETE", "/api/auth/passkeys/00000000-0000-0000-0000-000000000000", { key });
    ok(del.status === 403, `…and passkey removal (got ${del.status})`);
    const mfa = await srv.request("POST", "/api/auth/mfa-generate", { key }, {});
    ok(mfa.status === 403, `…and TOTP enrolment, as before (got ${mfa.status})`);
    const list = await srv.request("GET", "/api/auth/passkeys", { key });
    ok(list.status === 200, `listing is a read and still works for the key (got ${list.status})`);

    const cookie = await srv.login(admin.email);
    const sess = await srv.request("POST", "/api/auth/passkeys/register/options", { cookie }, {});
    ok(sess.status === 200 && typeof sess.json?.challenge === "string", `the owner's interactive session still gets registration options (got ${sess.status})`);
  } finally {
    await srv.teardown();
  }
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { for (const f of fails) console.log(`  - ${f}`); process.exit(1); }
