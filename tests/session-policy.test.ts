/**
 * Tenant session-security policy (FEAT-006..009): idle timeout, max concurrent sessions,
 * and IP binding — persisted per tenant and enforced in the auth path.
 *
 * The 2.550.0 audit flagged the Roles-page "Session Settings" card as advertising
 * security controls that could not be saved (editable fields with no persistence path,
 * a disabled IP-binding switch and Save button) — "false confidence." This feature
 * makes them real: a tenant-scoped policy store (default idle 0 / max 0 / ipBinding
 * false = the pre-feature no-op), an admin-only GET/PUT API, and enforcement in
 * server/auth.ts (idle timeout + IP binding per request; max-concurrent at login).
 *
 * Behavioral: clampPolicy + normalizeIp are pure/exported (no DB). Source-invariant:
 * the auth enforcement, the API, and the UI wiring.
 *
 * Usage: npx tsx tests/session-policy.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, "..");

const { clampPolicy, normalizeIp, DEFAULT_SESSION_POLICY } = await import("../server/sessionPolicy");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("Policy defaults are a strict no-op (pre-feature behavior):");
ok(DEFAULT_SESSION_POLICY.idleTimeoutMinutes === 0 && DEFAULT_SESSION_POLICY.maxConcurrentSessions === 0 && DEFAULT_SESSION_POLICY.ipBinding === false,
  "default policy = idle 0 / max 0 / ipBinding false (no enforcement until configured)");

console.log("\nclampPolicy bounds every field (a hand-edited row can't wedge the auth path):");
ok(clampPolicy({ idleTimeoutMinutes: 5000, maxConcurrentSessions: 999, ipBinding: true }).idleTimeoutMinutes === 1440,
  "idle timeout clamped to 1440 (24h)");
ok(clampPolicy({ idleTimeoutMinutes: 30, maxConcurrentSessions: 999, ipBinding: true }).maxConcurrentSessions === 100,
  "max concurrent clamped to 100");
ok(clampPolicy({ idleTimeoutMinutes: -5, maxConcurrentSessions: -1, ipBinding: false }).idleTimeoutMinutes === 0 &&
   clampPolicy({ idleTimeoutMinutes: -5, maxConcurrentSessions: -1, ipBinding: false }).maxConcurrentSessions === 0,
  "negative values floored to 0");
ok(clampPolicy({ idleTimeoutMinutes: NaN as any, maxConcurrentSessions: "x" as any, ipBinding: 1 as any }).idleTimeoutMinutes === 0,
  "NaN / non-numeric idle → 0 (never NaN into the timeout math)");
ok(clampPolicy({ idleTimeoutMinutes: 15.9, maxConcurrentSessions: 3.9, ipBinding: true }).idleTimeoutMinutes === 15,
  "fractional values truncated to int");

console.log("\nnormalizeIp strips the IPv4-mapped IPv6 prefix (stable binding comparison):");
ok(normalizeIp("::ffff:203.0.113.5") === "203.0.113.5", "::ffff: prefix stripped");
ok(normalizeIp("203.0.113.5") === "203.0.113.5", "plain IPv4 unchanged");

console.log("\nauth.ts enforces the policy:");
const auth = readFileSync(join(ROOT, "server", "auth.ts"), "utf8");
// The per-request enforcement lives in server/sessionGate.ts (shared with the
// /ws socket and SSE streams, AC-04) and is called from EVERY interactive branch
// of isAuthenticated — native and both passport branches (AC-05).
const gate = readFileSync(join(ROOT, "server", "sessionGate.ts"), "utf8");
ok((auth.match(/await rejectBySessionPolicy\(req, res,/g) ?? []).length >= 3,
  "isAuthenticated enforces the tenant's session policy on the native and both SSO branches");
ok(/getSessionPolicy\(t\)/.test(gate), "sessionGate loads the tenant's session policy");
ok(/if \(policy\.ipBinding\)[\s\S]{0,900}?boundIp !== curIp[\s\S]{0,200}?destroySession: true/.test(gate),
  "IP-binding mismatch destroys the session and 401s");
ok(/if \(policy\.idleTimeoutMinutes > 0\)[\s\S]{0,300}?now - last > idleMs[\s\S]{0,200}?destroySession: true/.test(gate),
  "idle-timeout expiry destroys the session and 401s");
ok(/enforceMaxConcurrentSessions\(userId, policy\.maxConcurrentSessions\)/.test(auth),
  "max-concurrent cap is enforced at session creation");

// The cap must ACTUALLY terminate over-cap sessions, not just stamp the audit row:
// the native auth path authenticates off the express-session STORE, not sessionAudit,
// so enforceMaxConcurrentSessions must destroy the session in the store too.
const sp = readFileSync(join(ROOT, "server", "sessionPolicy.ts"), "utf8");
ok(/getSessionStore\(\)\.destroy\(sid/.test(sp),
  "enforceMaxConcurrentSessions destroys the revoked session in the store (cap is not a no-op)");
ok(/req\.path \?\? ''\)\.startsWith\('\/api\/auth\/logout'\)/.test(auth), "logout is exempt (a user can always end their session)");

console.log("\nAPI is admin-gated + validated (server/securityRoutes.ts):");
const routes = readFileSync(join(ROOT, "server", "securityRoutes.ts"), "utf8");
ok(/router\.get\('\/session-policy', isAuthenticated, enforceTenantIsolation, requireAdmin/.test(routes), "GET /session-policy is admin-gated + tenant-scoped");
ok(/router\.put\('\/session-policy', securityMutationLimiter, isAuthenticated, enforceTenantIsolation, requireAdmin/.test(routes), "PUT /session-policy is admin-gated + rate-limited");
ok(/idleTimeoutMinutes: z\.number\(\)\.int\(\)\.min\(0\)\.max\(1440\)/.test(routes), "PUT validates the idle-timeout bound");
ok(/maxConcurrentSessions: z\.number\(\)\.int\(\)\.min\(0\)\.max\(100\)/.test(routes), "PUT validates the max-concurrent bound");

console.log("\nUI wires the previously-dead Session Settings card (client/src/pages/roles.tsx):");
const ui = readFileSync(join(ROOT, "client", "src", "pages", "roles.tsx"), "utf8");
ok(/queryKey: \["\/api\/security\/session-policy"\]/.test(ui), "the card loads the policy from the API");
ok(/sessionPolicyMutation[\s\S]{0,200}apiJson\("\/api\/security\/session-policy", "PUT"/.test(ui), "Save PUTs the policy");
ok(/value=\{idleTimeout\}[\s\S]{0,120}onChange=/.test(ui), "the timeout input is controlled (bound to state)");
ok(/<Switch checked=\{ipBinding\} onCheckedChange=\{setIpBinding\}/.test(ui), "the IP-binding switch is wired (no longer disabled)");
ok(/data-testid="button-save-session-settings"[\s\S]{0,200}onClick=\{\(\) => sessionPolicyMutation\.mutate/.test(ui),
  "Save Session Settings triggers the mutation (no longer a dead disabled button)");
ok(!/data-testid="button-save-session-settings"[^>]*disabled title="Session-policy configuration is not yet available"/.test(ui),
  "the old 'not yet available' disabled Save button is gone");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
