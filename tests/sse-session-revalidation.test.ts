/**
 * SSE live streams must revalidate the backing session (server/liveLogBus.ts
 * withSseSessionCheck + the /api/logs/live and /api/stream/threat-map routes).
 *
 * An SSE stream is a single long-lived HTTP request, so `isAuthenticated` runs ONCE
 * at connect and never again — a logged-out / deactivated / session-revoked user kept
 * receiving their tenant's live log tail (and threat-map feed) until they closed the
 * tab, defeating session revocation for the most sensitive real-time feed. The WS path
 * already re-checks the session on its heartbeat (websocket.ts revalidateSession); this
 * is the SSE analog. withSseSessionCheck drops the stream when the session is gone / no
 * longer authenticated / the user changed, and fails OPEN (keeps the stream) on a
 * transient store error or when no session id/store is recoverable — matching the WS path.
 *
 * (1) behavioral on the pure checker with a fake store; (2) source-invariants that both
 * SSE routes wire it in.
 * Run: npx tsx tests/sse-session-revalidation.test.ts
 */
import { readFileSync } from "fs";
import { join } from "path";
import { withSseSessionCheck, sseUserStateInvalid } from "../server/liveLogBus";
import { readRouteSource } from "./_route-source";

let passed = 0, failed = 0;
const failures: string[] = [];
const ok = (c: any, m: string) => { if (c) { passed++; console.log("  ✅", m); } else { failed++; failures.push(m); console.log("  ❌", m); } };
const read = (p: string) => readFileSync(join(process.cwd(), p), "utf8");

// Fake session store: store.get(sid, cb) → cb(err, session)
const store = (result: { err?: any; session?: any }) => ({ get: (_sid: string, cb: (e: any, s: any) => void) => cb(result.err ?? null, result.session ?? null) });

function decide(auth: any): "valid" | "invalid" {
  let out: "valid" | "invalid" | "" = "";
  withSseSessionCheck(auth, () => { out = "valid"; }, () => { out = "invalid"; });
  return out as "valid" | "invalid";
}

// Async variant: the DB re-check (getUser) resolves on a microtask, so await the branch.
function decideAsync(auth: any): Promise<"valid" | "invalid"> {
  return new Promise((resolve) => {
    withSseSessionCheck(auth, () => resolve("valid"), () => resolve("invalid"));
  });
}

async function main() {
  const U = "user-123";
  // Live session that still maps to the connect-time user → keep streaming.
  ok(decide({ sessionId: "s1", userId: U, sessionStore: store({ session: { user: { id: U } } }) }) === "valid",
    "a live session for the same user → onValid (stream continues)");
  ok(decide({ sessionId: "s1", userId: U, sessionStore: store({ session: { nativeUserId: U } }) }) === "valid",
    "a native-login session (nativeUserId) for the same user → onValid");

  // The revocation/deactivation case: session row deleted → store returns no session.
  ok(decide({ sessionId: "s1", userId: U, sessionStore: store({ session: null }) }) === "invalid",
    "a REVOKED/deleted session → onInvalid (stream dropped) — the headline fix");
  // Session exists but no longer authenticates a user.
  ok(decide({ sessionId: "s1", userId: U, sessionStore: store({ session: { cookie: {} } }) }) === "invalid",
    "a session with no user id → onInvalid");
  // Session now maps to a DIFFERENT user (session id reused/rebound).
  ok(decide({ sessionId: "s1", userId: U, sessionStore: store({ session: { user: { id: "someone-else" } } }) }) === "invalid",
    "a session whose user changed → onInvalid");

  // Fail-OPEN cases (must NOT drop a legitimate stream):
  ok(decide({ sessionId: "s1", userId: U, sessionStore: store({ err: new Error("db blip") }) }) === "valid",
    "a transient store error → onValid (never drop a live stream on a blip)");
  ok(decide({ sessionId: "s1", userId: undefined as any, sessionStore: store({ session: { user: { id: U } } }) }) === "valid",
    "no connect-time userId captured → existence check only (still valid while the session exists)");
  ok(decide({ sessionStore: undefined }) === "valid", "no session store (dev) → onValid (can't revalidate, fail open like the WS path)");
  ok(decide(undefined) === "valid", "no auth object at all → onValid");
  ok(decide({ sessionId: "s1", userId: U, sessionStore: {} }) === "valid", "a store without a .get method → onValid (no crash)");

  // ── DB re-check parity with the WS path: suspend / re-tenant drops the stream ──
  // The pure user-state decision (mirrors websocket.ts socketDropReasonForUserState).
  ok(sseUserStateInvalid("tenant-A", { id: U, isActive: true, tenantId: "tenant-A" }, "default") === false,
    "sseUserStateInvalid: same tenant + active → keep");
  ok(sseUserStateInvalid("tenant-A", null, "default") === true,
    "sseUserStateInvalid: user row gone → drop");
  ok(sseUserStateInvalid("tenant-A", { id: U, isActive: false, tenantId: "tenant-A" }, "default") === true,
    "sseUserStateInvalid: suspended (isActive=false) → drop");
  ok(sseUserStateInvalid("tenant-A", { id: U, isActive: true, tenantId: "tenant-B" }, "default") === true,
    "sseUserStateInvalid: RE-TENANTED (A→B) → drop — the cross-tenant-leak fix");
  ok(sseUserStateInvalid("default", { id: U, isActive: true, tenantId: null }, "default") === false,
    "sseUserStateInvalid: NULL db tenant resolves to defaultTenantId (matches connect derivation)");

  // End-to-end through withSseSessionCheck with a live session but a re-tenanted DB user.
  const liveSess = store({ session: { user: { id: U } } });
  ok(await decideAsync({
    sessionId: "s1", userId: U, tenantId: "tenant-A", defaultTenantId: "default",
    sessionStore: liveSess, getUser: async () => ({ id: U, isActive: true, tenantId: "tenant-B" }),
  }) === "invalid",
    "withSseSessionCheck: live session but user re-tenanted A→B → onInvalid (stream dropped)");
  ok(await decideAsync({
    sessionId: "s1", userId: U, tenantId: "tenant-A", defaultTenantId: "default",
    sessionStore: liveSess, getUser: async () => ({ id: U, isActive: false, tenantId: "tenant-A" }),
  }) === "invalid",
    "withSseSessionCheck: live session but user suspended → onInvalid");
  ok(await decideAsync({
    sessionId: "s1", userId: U, tenantId: "tenant-A", defaultTenantId: "default",
    sessionStore: liveSess, getUser: async () => ({ id: U, isActive: true, tenantId: "tenant-A" }),
  }) === "valid",
    "withSseSessionCheck: live session + same tenant + active → onValid (stream continues)");
  // Fail OPEN on a getUser (DB) blip — never drop a legitimate stream on a transient error.
  ok(await decideAsync({
    sessionId: "s1", userId: U, tenantId: "tenant-A", defaultTenantId: "default",
    sessionStore: liveSess, getUser: async () => { throw new Error("db blip"); },
  }) === "valid",
    "withSseSessionCheck: getUser throws (db blip) → onValid (fail open)");

  // ── Source-invariants: both SSE routes + the bus heartbeat wire the check in ──
  const bus = read("server/liveLogBus.ts");
  ok(/withSseSessionCheck\(auth,/.test(bus), "the /api/logs/live heartbeat calls withSseSessionCheck");
  const rt = readRouteSource();
  // Ground truth, not a copy of the call's current shape: the previous regex
  // capped the options object at 120 characters, so adding one more filter
  // field (sourceTypeFilter, 127 chars) failed the gate while the security
  // property — auth passed as the 4th argument — was completely intact. Match
  // the options object however many fields it grows, and assert on the
  // argument that matters.
  {
    const call = /subscribeLiveLogs\(\s*tenantId,\s*res,\s*\{[\s\S]*?\}\s*,\s*(\w+)\s*\)/.exec(rt);
    ok(!!call && call[1] === "auth",
      `/api/logs/live passes an auth object into subscribeLiveLogs (4th arg = ${call?.[1] ?? "MISSING"})`);
  }
  ok(/withSseSessionCheck\(_sseAuth,/.test(rt), "the threat-map SSE interval revalidates via withSseSessionCheck");
  // Both routes derive the session from the request (not client input).
  ok(/sessionId:\s*req\.sessionID/.test(rt) && /sessionStore:\s*req\.sessionStore/.test(rt),
    "the SSE auth is derived from req.sessionID / req.sessionStore (server-side, not client-supplied)");
  // Both SSE auth objects thread the connect tenant + a getUser so the heartbeat can
  // re-derive active-status/tenant from the DB (suspend / re-tenant drop parity with WS).
  ok((rt.match(/getUser:\s*\(id: string\)\s*=>\s*storage\.getUser\(id\)/g) || []).length >= 2,
    "both SSE routes wire storage.getUser into the revalidation auth (DB re-check)");
  ok((rt.match(/defaultTenantId:\s*DEFAULT_TENANT_ID/g) || []).length >= 2,
    "both SSE routes pass DEFAULT_TENANT_ID so a NULL db tenant resolves consistently");

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  SSE session revalidation: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) { console.log("\nFailures:\n  - " + failures.join("\n  - ")); process.exit(1); }
  console.log("\n✅ SSE live streams drop on session revocation/deactivation/suspend/re-tenant and fail open on a blip — matching the WS path.");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
