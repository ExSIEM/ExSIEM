/**
 * Deception honeypots must not shadow SPA client routes (deception audit: the
 * cross-tenant navigation/availability half of the dispatch item).
 *
 * The honeypot dispatcher is mounted BEFORE the SPA catch-all, so a honeypot on a
 * real client route (/dashboard, /offenses, …) would return the decoy instead of
 * index.html for EVERY tenant and every visitor. isReservedHoneypotPath now
 * refuses the entire SPA route namespace (SPA_CLIENT_ROOTS) in addition to the
 * backend roots.
 *
 * This is a FAIL-CLOSED drift gate: it parses the SPA route table from
 * client/src/App.tsx and asserts every top-level route segment is reserved. A new
 * SPA route that isn't added to SPA_CLIENT_ROOTS fails the build — so a future
 * route can't silently become shadowable. It also confirms the built-in decoy
 * paths are NOT accidentally reserved (they must still be registerable).
 *
 * Usage: npx tsx tests/deception-spa-reserved-roots.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgres://u:p@localhost:5432/db";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "x".repeat(40);

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const { isReservedHoneypotPath, _getReservedHoneypotRoots } = await import("../server/deceptionEngine");
const { spa, api } = _getReservedHoneypotRoots();
const reserved = new Set<string>([...spa, ...api]);

// Parse the SPA route table.
const app = readFileSync(join(__dirname, "..", "client", "src", "App.tsx"), "utf8");
const spaSegments = new Set<string>();
for (const m of app.matchAll(/<Route\s+path="(\/[a-zA-Z0-9._:-]*)"/g)) {
  const path = m[1];
  if (path === "/") continue; // root handled separately (always reserved)
  const seg = path.split("/")[1]?.split(":")[0]?.toLowerCase();
  if (seg) spaSegments.add(seg);
}

console.log("\n=== fail-closed: every SPA route segment is reserved ===");
ok(spaSegments.size > 50, `parsed ${spaSegments.size} SPA route segments from App.tsx`);
const unreserved = [...spaSegments].filter((s) => !reserved.has(s));
ok(unreserved.length === 0,
  unreserved.length === 0
    ? "every SPA client-route segment is in the reserved set"
    : `SPA routes NOT reserved (add to SPA_CLIENT_ROOTS): ${unreserved.join(", ")}`);

console.log("\n=== SPA routes are refused as honeypot paths ===");
for (const p of ["/dashboard", "/offenses", "/offenses/123", "/users", "/billing", "/sso-config"]) {
  ok(isReservedHoneypotPath(p) === true, `honeypot at ${p} is refused (would shadow the SPA)`);
}
ok(isReservedHoneypotPath("/") === true, "root / is refused");
// /login is NOT an SPA route (login is served at "/"), so it remains a valid
// fake-login decoy path — reserving it would wrongly block legitimate bait.
ok(isReservedHoneypotPath("/login") === false, "/login stays a valid decoy (not an SPA route)");

console.log("\n=== built-in decoy paths + generic bait remain registerable ===");
for (const p of ["/.env", "/admin", "/.git/config", "/backup.sql", "/wp-admin/admin-ajax.php",
                 "/admin-export", "/wp-login.php", "/phpmyadmin", "/.aws/credentials"]) {
  ok(isReservedHoneypotPath(p) === false, `decoy path ${p} is still allowed`);
}
// Boundary: a decoy whose segment merely PREFIXES a reserved one is still allowed.
ok(isReservedHoneypotPath("/api-internal-backup") === false,
  "/api-internal-backup (segment 'api-internal-backup', not 'api') is allowed");

console.log("\n=== decoy paths are disjoint from the reserved set (no built-in is blocked) ===");
for (const decoy of ["/.env", "/admin", "/.git/config", "/backup.sql", "/wp-admin/admin-ajax.php", "/admin-export"]) {
  const seg = decoy.split("/")[1]?.toLowerCase();
  ok(!reserved.has(seg!), `built-in decoy segment '${seg}' is NOT reserved (built-in traps still register)`);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
