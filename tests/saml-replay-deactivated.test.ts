/**
 * SAML SSO hardening — assertion single-use replay guard + deactivated-account
 * rejection (SAML audit F1, F2).
 *
 *  F1 (MEDIUM) — validateInResponseTo:"ifPresent" binds SP-initiated Responses to
 *  their AuthnRequest, but an IdP-initiated (unsolicited) Response carries no
 *  InResponseTo and so bypasses node-saml's request cache — a validly-signed
 *  assertion captured from a proxy/TLS log could be POSTed to the ACS repeatedly
 *  within its NotOnOrAfter window. Each assertion ID is now tracked once and a
 *  replay is rejected (both verify callbacks).
 *
 *  F2 (LOW→MEDIUM) — the SAML verify callbacks never checked isActive, so a
 *  deactivated user could complete the handshake (mint a cookie + a misleading
 *  login_success). Both callbacks now fail closed on isActive===false. (The SAML
 *  callback selects the full user row, so isActive is available here — unlike the
 *  storage.getUser projection path used by OIDC.)
 *
 * Behavioral (replay function) + source-invariant (callback guards).
 *
 * Usage: npx tsx tests/saml-replay-deactivated.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

process.env.DATABASE_URL = process.env.DATABASE_URL || "postgres://u:p@localhost:5432/db";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-of-sufficient-length-1234567890";

const __dirname = dirname(fileURLToPath(import.meta.url));

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const src = readFileSync(join(__dirname, "..", "server", "samlAuth.ts"), "utf8");
const mod = await import("../server/samlAuth.ts");
const { samlAssertionIsReplay } = mod as any;

console.log("F1 — assertion single-use replay guard (behavioral):");
const t0 = 1_000_000;
ok(samlAssertionIsReplay("assertion-abc", t0) === false, "first sighting of an assertion ID is accepted");
ok(samlAssertionIsReplay("assertion-abc", t0 + 1000) === true, "the SAME assertion ID within the window is a replay");
ok(samlAssertionIsReplay("assertion-xyz", t0 + 2000) === false, "a different assertion ID is accepted");
// After the TTL (10 min) the id is no longer cached (it would re-insert, not replay).
ok(samlAssertionIsReplay("assertion-abc", t0 + 11 * 60 * 1000) === false, "past the TTL the id is expired (not a replay)");

console.log("\nF1/F2 — guards wired into the verify callbacks (source):");
ok(
  /samlAssertionIsReplay\(assertionId\)/.test(src) && (src.match(/samlAssertionIsReplay\(assertionId\)/g) || []).length >= 2,
  "both verify callbacks call the replay guard",
);
ok(
  /extractAssertionId\(profile\)/.test(src),
  "the assertion ID is extracted from the SAML profile",
);
ok(
  (src.match(/isActive === false/g) || []).length >= 2,
  "both verify callbacks reject a deactivated account (isActive===false)",
);
ok(
  /isActive === false[\s\S]{0,120}?return done\(null, false\)/.test(src),
  "a deactivated account fails closed (done(null,false), no session)",
);

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
