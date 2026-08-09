/**
 * Audit-wave-2 LOW hardening (live-query/fleet + API-key audits).
 *
 * 1. Fleet node SSRF guard asymmetry: /api/fleet/alerts validated each stored
 *    cluster-node address before fetching, but /api/fleet/nodes/:id/ping called
 *    pollNode() (which fetches http://<ip>:<port>/…) with NO guard. A loopback/
 *    private/link-local/metadata address landing in cluster_nodes would be fetched
 *    by the ping path. The check is now a shared isSafeNodeAddress() helper applied
 *    by BOTH routes.
 *
 * 2. API-key rotate revived a revoked key: rotate clones the source key's metadata
 *    into a fresh ACTIVE secret, but fetchKey never checked isActive/revokedAt/
 *    expiresAt, so rotating a deliberately-revoked (not-yet-purged) key resurrected
 *    that credential lineage. Rotate now refuses a revoked/inactive/expired source.
 *
 * Usage: npx tsx tests/fleet-apikey-hardening.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgres://u:p@localhost:5432/db";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";
process.env.CLUSTER_KEY = process.env.CLUSTER_KEY || "test-cluster-key";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const { isSafeNodeAddress } = await import("../server/fleetRoutes");

console.log("\n=== isSafeNodeAddress rejects unsafe / accepts public ===");
// Unsafe addresses (SSRF targets) must be rejected.
for (const [ip, why] of [
  ["127.0.0.1", "loopback"], ["10.0.0.5", "private-10"], ["192.168.1.1", "private-192.168"],
  ["172.16.0.1", "private-172.16"], ["169.254.169.254", "link-local/metadata"],
  ["100.64.0.1", "CGNAT"], ["0.0.0.0", "any"], ["::1", "ipv6-loopback"],
  ["fd00::1", "ipv6-ula"], ["fe80::1", "ipv6-link-local"],
  ["metadata.google.internal", "gcp-metadata"], ["2130706433", "decimal-IP"],
  ["0x7f000001", "hex-IP"], ["::ffff:127.0.0.1", "ipv4-mapped"],
  ["not-an-ip", "hostname"],
] as const) {
  ok(isSafeNodeAddress(ip, 8080) === false, `rejects ${ip} (${why})`);
}
// Public routable addresses accepted.
ok(isSafeNodeAddress("8.8.8.8", 443) === true, "accepts public IPv4 8.8.8.8");
ok(isSafeNodeAddress("203.0.113.10", 9200) === true, "accepts public IPv4 203.0.113.10");
// Bad ports rejected.
ok(isSafeNodeAddress("8.8.8.8", 0) === false, "rejects port 0");
ok(isSafeNodeAddress("8.8.8.8", 70000) === false, "rejects port > 65535");
ok(isSafeNodeAddress("8.8.8.8", "abc") === false, "rejects non-numeric port");
ok(isSafeNodeAddress(null, 443) === false, "rejects null address");

console.log("\n=== source: both fleet routes use the shared guard ===");
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
const __dirname = dirname(fileURLToPath(import.meta.url));
const fleet = readFileSync(join(__dirname, "..", "server", "fleetRoutes.ts"), "utf8");
ok((fleet.match(/isSafeNodeAddress\(/g) || []).length >= 3,
  "isSafeNodeAddress is defined and used by both the alerts filter and the ping route");
const pingRoute = fleet.slice(fleet.indexOf('"/api/fleet/nodes/:nodeId/ping"'),
                             fleet.indexOf("Return the newly inserted metrics"));
ok(/isSafeNodeAddress\(row\.ip_address, row\.port\)/.test(pingRoute),
  "the ping route guards row.ip_address/port before pollNode");
ok(/await pollNode\(/.test(pingRoute) &&
   pingRoute.indexOf("if (!isSafeNodeAddress") < pingRoute.indexOf("await pollNode("),
  "the guard runs BEFORE the pollNode call");

console.log("\n=== source: api-key rotate refuses a dead source key ===");
const keys = readFileSync(join(__dirname, "..", "server", "apiKeyRoutes.ts"), "utf8");
const rotate = keys.slice(keys.indexOf('"/api/api-keys/:id/rotate"'),
                          keys.indexOf("api_key_rotated"));
ok(/!row\.isActive \|\| row\.revokedAt \|\| \(row\.expiresAt/.test(rotate),
  "rotate rejects a revoked/inactive/expired source key");
ok(/res\.status\(409\)/.test(rotate), "the refusal is a 409");
ok(rotate.indexOf("row.isActive") < rotate.indexOf("db.insert"),
  "the liveness guard runs before the new key is inserted");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
