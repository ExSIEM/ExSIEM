/**
 * Web-Push notification send must pin the connection at connect time (SSRF /
 * DNS-rebind on the one outbound target that wasn't guarded).
 *
 * Every other outbound integration in this codebase (integrationService, soarEngine,
 * realtimePipeline webhook, cloud pollers, AI custom endpoints) reaches the network
 * through the connect-time-pinned helpers in server/lib/ssrfGuard.ts
 * (safeFetchJson / guardedFetch), so a public hostname that is later DNS-rebound to
 * an internal/metadata IP is refused at connect. The web-push send path
 * (webPushService.ts broadcastToTenant → webPush.sendNotification) was the ONE
 * exception: it relied solely on the pre-flight isPublicFetchUrlSafe check performed
 * once at /api/push/subscribe (pushRoutes.ts), then let the `web-push` library
 * re-resolve the endpoint host itself at send time with default Node DNS and NO IP
 * pin. That is exactly the resolve-then-fetch TOCTOU the guard module exists to close.
 *
 * A tenant user (route is isAuthenticated + enforceTenantIsolation only — no admin
 * role) subscribes an endpoint whose host currently resolves to a public IP (passes
 * the subscribe-time check), then flips the DNS record to 169.254.169.254 (cloud
 * metadata) or an internal service IP; the next high/critical offense broadcast POSTs
 * to that internal address — a blind SSRF primitive.
 *
 * The fix pins the send socket to guardedLookup via an exported guarded https.Agent
 * (the connected IP IS the checked IP) AND re-validates the endpoint immediately
 * before each send (fails closed on unresolvable / newly-private), plus a send timeout.
 *
 * Behavioral (the guarded agent's lookup actually refuses a private-resolving host)
 * + source-invariant on the send wiring.
 *
 * Usage: npx tsx tests/webpush-ssrf-pin.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
import { Agent as HttpsAgent } from "https";
import { guardedHttpsAgent } from "../server/lib/ssrfGuard";

const __dirname = dirname(fileURLToPath(import.meta.url));

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("guardedHttpsAgent pins the socket resolver so a rebind is refused at connect:");

ok(guardedHttpsAgent instanceof HttpsAgent, "guardedHttpsAgent is an https.Agent");
const lookupFn = (guardedHttpsAgent as any).options?.lookup;
ok(typeof lookupFn === "function", "the agent carries a custom lookup (the connect-time pin)");

// Behavioral: a host that resolves to a loopback/private address must be REFUSED by
// the agent's lookup — this is the actual SSRF block. Reverting `lookup: guardedLookup`
// leaves options.lookup undefined (or the default resolver), which would NOT error.
await new Promise<void>((resolve) => {
  if (typeof lookupFn !== "function") { resolve(); return; }
  lookupFn("localhost", { all: false }, (err: any, addr: any) => {
    ok(!!err && /SSRF blocked/i.test(String(err?.message)),
      `the agent lookup refuses a loopback-resolving host (got: ${err ? err.message : `addr ${addr} with no error`})`);
    resolve();
  });
});

console.log("\nwebPushService send path is pinned + re-validated (source-invariant):");

const svc = readFileSync(join(__dirname, "..", "server", "webPushService.ts"), "utf8");

ok(
  /import\s*\{[^}]*\bguardedHttpsAgent\b[^}]*\}\s*from\s*["']\.\/lib\/ssrfGuard["']/.test(svc),
  "webPushService imports guardedHttpsAgent from ssrfGuard",
);
ok(
  /import\s*\{[^}]*\bisPublicFetchUrlSafe\b[^}]*\}\s*from\s*["']\.\/lib\/ssrfGuard["']/.test(svc),
  "webPushService imports isPublicFetchUrlSafe from ssrfGuard",
);

// The send re-validates the stored endpoint immediately before dispatching.
ok(
  /if\s*\(\s*!\(await isPublicFetchUrlSafe\(sub\.endpoint\)\)\s*\)/.test(svc),
  "the endpoint is re-validated with isPublicFetchUrlSafe before each send",
);

// The sendNotification call pins the socket to the guarded agent (and sets a timeout).
ok(
  /webPush\.sendNotification\([\s\S]{0,300}?agent:\s*guardedHttpsAgent/.test(svc),
  "sendNotification is given agent: guardedHttpsAgent (connect-time IP pin)",
);
ok(
  /webPush\.sendNotification\([\s\S]{0,300}?timeout:\s*\d+/.test(svc),
  "sendNotification is given a send timeout (a hung internal host can't stall the broadcast)",
);

// The old un-pinned send (no agent) must be gone.
ok(
  !/webPush\.sendNotification\(\s*\{\s*endpoint:[\s\S]{0,180}?\{\s*TTL:\s*86400\s*\}\s*\)/.test(svc),
  "the old un-pinned { TTL: 86400 } send (no agent) is removed",
);

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
