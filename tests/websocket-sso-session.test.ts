/**
 * WebSocket auth accepts every session shape the server actually writes.
 *
 * Passport serializes OIDC/SAML logins under session.passport.user (the app's
 * own revocation SQL reads sess->'passport'->'user'); native logins write
 * session.nativeUserId. Nothing in server/ ever writes a top-level
 * session.user — yet that was the only non-native field the socket check read,
 * so every SSO session was rejected with 401 at upgrade: fail-closed, but SSO
 * users silently lost the live alert feed and cache invalidations.
 */
import { readFileSync } from "fs";

let passed = 0, failed = 0;
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; console.log("  ❌ " + msg); } }

async function main() {
  const { sessionUserId } = await import("../server/websocket");

  console.log("\n── sessionUserId resolves each login path ──");
  ok(sessionUserId({ passport: { user: { id: "u-oidc" } } }) === "u-oidc", "OIDC/SAML: session.passport.user.id");
  ok(sessionUserId({ passport: { user: { claims: { sub: "u-sub" } } } }) === "u-sub", "OIDC: falls back to passport.user.claims.sub");
  ok(sessionUserId({ nativeUserId: "u-native" }) === "u-native", "native: session.nativeUserId");
  ok(sessionUserId({ user: { id: "u-legacy" } }) === "u-legacy", "legacy: session.user.id still honoured");
  ok(sessionUserId({}) === undefined && sessionUserId(null) === undefined, "an unauthenticated session resolves to nothing (fail closed)");

  console.log("\n── every session read in the manager goes through it ──");
  const src = readFileSync(new URL("../server/websocket.ts", import.meta.url), "utf8")
    .replace(/\/\/[^\n]*/g, "");
  ok(!/sessionData\?\.user\?\.id \|\| sessionData\?\.nativeUserId/.test(src),
    "checkSessionAuth no longer reads only user.id || nativeUserId");
  ok(!/data\?\.user\?\.id \|\| data\?\.nativeUserId/.test(src),
    "revalidation no longer reads only user.id || nativeUserId");
  ok(/passport\?\.user\?\.id/.test(src), "the upgrade handler reads passport.user");
  ok((src.match(/sessionUserId\(/g) ?? []).length >= 3, "sessionUserId is used by the auth check and the revalidation loop");

  console.log(`\n  WebSocket SSO session: ${passed} passed, ${failed} failed`);
  if (failed > 0) process.exit(1);
}
main().catch((e) => { console.error(e); process.exit(1); });
