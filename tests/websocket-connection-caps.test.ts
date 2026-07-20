/**
 * WebSocket connection caps + broadcast tenant re-check (realtime audit: MEDIUM +
 * LOW).
 *
 * MEDIUM (M1): at MAX_CONNECTIONS_PER_TENANT the manager EVICTED the oldest socket,
 * so one authenticated member of a tenant could open 50 sockets and deterministically
 * knock every other member of their tenant off the realtime feed (in-tenant DoS),
 * with no per-user or global ceiling. It now REJECTS the offender's new socket
 * (per-user + per-tenant + global caps) so a flood harms only the flooder.
 *
 * LOW (L3): broadcastToTenant trusted Set membership; broadcastToChannel additionally
 * re-checked client.tenantId === tenantId. Added the same defense-in-depth re-check
 * to broadcastToTenant so a future mis-bucketing fails closed.
 *
 * Source-invariant (WebSocket server; not unit-instantiable without a live upgrade).
 * Usage: npx tsx tests/websocket-connection-caps.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const src = readFileSync(join(__dirname, "..", "server", "websocket.ts"), "utf8");
const addClient = src.slice(src.indexOf("private addClient("), src.indexOf("private subscribeToChannel("));

console.log("\n=== connection caps: reject over-quota, never evict existing ===");
ok(/MAX_CONNECTIONS_PER_USER\s*=\s*\d+/.test(src), "a per-user connection cap is defined");
ok(/MAX_CONNECTIONS_GLOBAL\s*=\s*\d+/.test(src), "a global connection ceiling is defined");
ok(/MAX_CONNECTIONS_PER_TENANT\s*=\s*\d+/.test(src), "the per-tenant cap is retained");

// The old evict-oldest policy must be gone.
ok(!/tenantClients\.values\(\)\.next\(\)\.value/.test(addClient) && !/oldest\.terminate\(\)/.test(src),
  "the evict-oldest policy is removed (no more knocking off existing tenant-mates)");

// Per-user cap counts same-user sockets and rejects the new one.
ok(/for \(const c of tenantClients\) if \(c\.userId === ws\.userId\) userCount\+\+/.test(addClient),
  "addClient counts the caller's existing sockets for the per-user cap");
ok(/userCount >= this\.MAX_CONNECTIONS_PER_USER[\s\S]{0,140}?rejectConnection[\s\S]{0,140}?return/.test(addClient),
  "over the per-user cap the NEW socket is rejected (return, not evict)");

// Per-tenant cap rejects the new socket.
ok(/tenantClients\.size >= this\.MAX_CONNECTIONS_PER_TENANT[\s\S]{0,140}?rejectConnection[\s\S]{0,140}?return/.test(addClient),
  "over the per-tenant cap the NEW socket is rejected (return, not evict)");

// Global ceiling checked before bucketing.
ok(/this\.wss\?\.clients\?\.size[\s\S]{0,60}?MAX_CONNECTIONS_GLOBAL[\s\S]{0,120}?rejectConnection/.test(addClient),
  "a global ceiling rejects new sockets when server capacity is reached");

console.log("\n=== rejectConnection closes cleanly, not terminate-existing ===");
const reject = src.slice(src.indexOf("private rejectConnection("), src.indexOf("private addClient("));
ok(/ws\.send\(/.test(reject) && /ws\.close\(1013/.test(reject),
  "rejectConnection notifies the client and closes with 1013 (try-again-later)");

console.log("\n=== broadcastToTenant defense-in-depth tenant re-check ===");
const btt = src.slice(src.indexOf("broadcastToTenant("), src.indexOf("broadcastToChannel("));
ok(/if \(client\.tenantId === tenantId\) this\.safeSend/.test(btt),
  "broadcastToTenant re-verifies client.tenantId === tenantId before sending");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
