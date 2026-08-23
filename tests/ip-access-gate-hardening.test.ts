/**
 * IP-access-control gate — private-range exemption no longer nullifies rules,
 * and the PATCH rule route validates its input like POST does.
 *
 * FINDING 1 (HIGH): `passesIpAccessGate` short-circuited to "allow" whenever the
 * derived client IP was loopback OR anywhere in the RFC-1918 / link-local space —
 * applied to the *forwarded* req.ip. On any on-prem LAN deploy that made every
 * block/allow rule a no-op for internal-sourced clients. The blanket private
 * exemption is now off by default (self-recovery is still guaranteed by the
 * /api/ip-access-rules route exemption) and only restorable via an explicit
 * opt-in env (IP_ACCESS_EXEMPT_PRIVATE=1).
 *
 * FINDING 4 (LOW/MEDIUM): the PATCH /api/ip-access-rules/:id handler passed
 * ruleType / ipAddress / cidrRange straight through without the validation POST
 * enforces, so a rule could be mutated into an inert/lockout state. PATCH now
 * mirrors POST's validation.
 *
 * Source-invariant: asserts the surviving code shape of both handlers.
 *
 * Usage: npx tsx tests/ip-access-gate-hardening.test.ts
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

const security = readFileSync(join(__dirname, "..", "server", "security.ts"), "utf8");
const apiKeyRoutes = readFileSync(join(__dirname, "..", "server", "apiKeyRoutes.ts"), "utf8");

console.log("IP-gate: private-range exemption is no longer unconditional (security.ts):");

// Isolate the passesIpAccessGate body.
const gateStart = security.indexOf("async function passesIpAccessGate");
// Slice to the END of the function, not a fixed byte count. This was
// `gateStart + 2200`, and the function grew to 3,281 chars when it learned to
// serve the last-known rule set through a policy-store outage (EX63-007) —
// pushing `evaluateIpAccessRules` from offset ~1,900 to 2,814, outside the
// window. The assertion below then failed over a window size while the property
// it checks was untouched. A window measured in bytes expires.
const gateEnd = security.indexOf("\n}\n", gateStart);
const gateBody = gateEnd > gateStart ? security.slice(gateStart, gateEnd + 3) : security.slice(gateStart);
ok(gateStart !== -1, "passesIpAccessGate located");
ok(gateBody.length > 800 && gateEnd > gateStart, `gate body slice reaches its end (${gateBody.length} chars)`);

// The old unconditional `if (!ip || isLoopbackOrPrivateIp(ip)) return true;` is gone.
ok(
  !/if\s*\(\s*!ip\s*\|\|\s*isLoopbackOrPrivateIp\(ip\)\s*\)\s*return true/.test(gateBody),
  "the unconditional private-IP exemption on req.ip is removed",
);

// A missing IP still fails open (anti-lockout), but as its own guard.
ok(
  /if\s*\(\s*!ip\s*\)\s*return true/.test(gateBody),
  "undeterminable client IP still returns true (anti-lockout), on its own",
);

// The private exemption now requires the explicit opt-in env AND still calls
// isLoopbackOrPrivateIp — i.e. it's gated, not gone entirely.
ok(
  /process\.env\.IP_ACCESS_EXEMPT_PRIVATE\s*===\s*["']1["']\s*&&\s*isLoopbackOrPrivateIp\(ip\)/.test(gateBody),
  "private exemption is gated behind IP_ACCESS_EXEMPT_PRIVATE=1 opt-in",
);

// Rules are still evaluated (the gate reaches the rule-eval path).
//
// Matched on the SHAPE rather than on one helper's name: this pinned
// `getCachedActiveIpRules(tenantId)` and went red when that helper became
// `readActiveIpRules(tenantId)` — which returns fresh/stale/unavailable so a
// policy-store failure keeps enforcing the last known rules instead of allowing
// everything (EX63-007). The rename was the fix, not a regression, and the
// property this line exists for — the gate reads the tenant's rules and
// evaluates them against the client IP — was never in question.
ok(
  /\bread\w*IpRules\(tenantId\)|getCachedActiveIpRules\(tenantId\)/.test(gateBody) &&
    /evaluateIpAccessRules/.test(gateBody),
  "gate still evaluates the tenant's rules against the client IP",
);

// The /api/ip-access-rules self-recovery exemption is still present (this is
// what preserves recoverability now that the blanket private exemption is off).
ok(
  /req\.path[\s\S]{0,80}?startsWith\(["']\/api\/ip-access-rules["']\)[\s\S]{0,40}?return true/.test(gateBody),
  "self-recovery exemption for /api/ip-access-rules is retained",
);

console.log("\nPATCH rule route validates input like POST (apiKeyRoutes.ts):");

// Isolate the PATCH /api/ip-access-rules/:id handler.
const patchStart = apiKeyRoutes.indexOf('app.patch("/api/ip-access-rules/:id"');
const patchBody = apiKeyRoutes.slice(patchStart, apiKeyRoutes.indexOf("app.delete(", patchStart));
ok(patchStart !== -1, "PATCH handler located");

ok(
  /ruleType\s*!==\s*undefined\s*&&\s*ruleType\s*!==\s*["']allow["']\s*&&\s*ruleType\s*!==\s*["']block["']/.test(patchBody),
  "PATCH rejects a non-enum ruleType",
);
ok(
  /ipAddress\s*!==\s*undefined\s*&&\s*!isValidIpOrCidr\(ipAddress\)/.test(patchBody),
  "PATCH rejects an invalid ipAddress",
);
ok(
  /cidrRange[\s\S]{0,60}?!isValidIpOrCidr\(cidrRange\)/.test(patchBody),
  "PATCH rejects an invalid cidrRange",
);
ok(
  (patchBody.match(/res\.status\(400\)/g) || []).length >= 3,
  "PATCH returns 400 on each malformed field",
);

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
