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
 * Audit 2.1339.0 L-01 added the two streams that had been left out, and one
 * clause they needed that the tenant-scoped streams did not: ROLE LOSS. The
 * superadmin-only update stream (`/api/system/update/stream` — self-update
 * output: filesystem paths, remote URLs, build output for the whole platform)
 * and the platform-GLOBAL ingest-metrics stream (`/api/stream/ingest-metrics` —
 * cross-tenant EPS, queue depth, drop totals) authorized at connect and never
 * again. Demoting a user does NOT revoke their session, so a session-existence
 * check alone would have missed exactly the case that matters on a privileged
 * stream: `withSseSessionCheck` now re-derives the user's CURRENT effective role
 * from the database and drops the stream when it no longer reaches the floor the
 * route requires, applying the connect-time request's own tenant-switch clamp.
 *
 * (1) behavioral on the pure checkers with a fake store; (2) source-invariants that
 * all four SSE routes wire it in.
 *
 * RED-PROOF: in server/liveLogBus.ts make `sseRoleInvalid` return false and the
 * role cases go red; delete the `withSseSessionCheck` call from the update
 * stream's heartbeat in server/updateService.ts, or from the ingest-metrics
 * tick in server/routes.ts, and their source-invariants go red.
 *
 * Run: npx tsx tests/sse-session-revalidation.test.ts
 */
import { readFileSync } from "fs";
import { join } from "path";
// The assurance re-check reads the tenant session policy (lazily importing the db
// module); an unreachable database answers the disabled default policy.
process.env.DATABASE_URL ||= "postgresql://gate:gate@127.0.0.1:1/gate_import_only";
import { withSseSessionCheck, sseUserStateInvalid, sseRoleInvalid } from "../server/liveLogBus";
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
  // A realistic native session (every native login stamps loginAt): since AC-04
  // the revalidation also re-asks the lifetime / MFA / policy gate.
  const liveSess = store({ session: { nativeUserId: U, loginAt: Date.now() } });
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

  // ── L-01: role loss closes a privileged stream ──────────────────────────────
  // The pure decision first (mirrors sseUserStateInvalid's shape).
  ok(sseRoleInvalid({ requiredRole: "superadmin" }, { role: "superadmin" }) === false,
    "sseRoleInvalid: still superadmin → keep");
  ok(sseRoleInvalid({ requiredRole: "superadmin" }, { role: "admin" }) === true,
    "sseRoleInvalid: DEMOTED superadmin → admin → drop — the privileged-stream fix");
  ok(sseRoleInvalid({ requiredRole: "admin" }, { role: "analyst" }) === true,
    "sseRoleInvalid: demoted admin → analyst → drop (the platform ingest-metrics stream)");
  ok(sseRoleInvalid({ requiredRole: "admin" }, { role: "superadmin" }) === false,
    "sseRoleInvalid: a HIGHER role still clears the floor");
  ok(sseRoleInvalid({ requiredRole: "superadmin" }, { role: null }) === true,
    "sseRoleInvalid: a NULL role reads as viewer (fail closed), never as 'unchanged'");
  ok(sseRoleInvalid({}, { role: "viewer" }) === false,
    "sseRoleInvalid: a stream that declares no floor is unaffected (tenant streams keep their old behaviour)");
  // The connect-time request's clamp is applied to the CURRENT db role, so a
  // switched MSSP request cannot hold a superadmin stream open by being clamped
  // at connect and re-read unclamped later.
  ok(sseRoleInvalid({ requiredRole: "superadmin", effectiveRoleOf: () => "analyst" as any }, { role: "superadmin" }) === true,
    "sseRoleInvalid: the connect-time clamp is re-applied to the current role (a switched MSSP request stays clamped)");

  // End-to-end: a live session whose user is still active but no longer holds the role.
  ok(await decideAsync({
    sessionId: "s1", userId: U, tenantId: "tenant-A", defaultTenantId: "default", requiredRole: "superadmin",
    sessionStore: liveSess, getUser: async () => ({ id: U, isActive: true, tenantId: "tenant-A", role: "admin" }),
  }) === "invalid",
    "withSseSessionCheck: live session, active user, but DEMOTED out of superadmin → onInvalid (privileged stream dropped)");
  ok(await decideAsync({
    sessionId: "s1", userId: U, tenantId: "tenant-A", defaultTenantId: "default", requiredRole: "superadmin",
    sessionStore: liveSess, getUser: async () => ({ id: U, isActive: true, tenantId: "tenant-A", role: "superadmin" }),
  }) === "valid",
    "withSseSessionCheck: still superadmin → onValid (stream continues)");
  // A PLATFORM stream has no tenant of its own; the db re-check must still run.
  ok(await decideAsync({
    sessionId: "s1", userId: U, defaultTenantId: "default", requiredRole: "admin",
    sessionStore: liveSess, getUser: async () => ({ id: U, isActive: false, role: "admin" }),
  }) === "invalid",
    "withSseSessionCheck: a platform stream with no tenantId still drops a SUSPENDED user (requiredRole alone triggers the db re-check)");
  ok(await decideAsync({
    sessionId: "s1", userId: U, defaultTenantId: "default", requiredRole: "admin",
    sessionStore: liveSess, getUser: async () => { throw new Error("db blip"); },
  }) === "valid",
    "withSseSessionCheck: a db blip on a privileged stream still fails OPEN (never drop a legitimate stream on a blip)");

  // ── L-01: the shared tick actually revalidates, on the cadence it promises ──
  {
    const { revalidatingSseTick } = await import("../server/liveLogBus");
    // A live session, but a user who has been demoted out of the floor.
    const demoted = {
      sessionId: "s1", userId: U, tenantId: "tenant-A", defaultTenantId: "default", requiredRole: "superadmin",
      sessionStore: store({ session: { nativeUserId: U, loginAt: Date.now() } }),
      getUser: async () => ({ id: U, isActive: true, tenantId: "tenant-A", role: "admin" }),
    } as any;
    let ticks = 0, drops = 0;
    const tick = revalidatingSseTick(demoted, () => { ticks++; }, () => { drops++; }, 5);
    for (let i = 0; i < 4; i++) tick();
    await new Promise((r) => setTimeout(r, 20));
    ok(ticks === 4 && drops === 0, `the first four ticks just do the work — no session-store read per frame (ticks ${ticks}, drops ${drops})`);
    tick();
    await new Promise((r) => setTimeout(r, 20));
    ok(drops === 1, `the fifth REVALIDATES and drops the demoted viewer (drops ${drops})`);
    ok(ticks === 4, `…and does not also emit that frame (ticks ${ticks})`);

    // The same cadence must keep a legitimate stream running.
    let ticks2 = 0, drops2 = 0;
    const okTick = revalidatingSseTick({ ...demoted, getUser: async () => ({ id: U, isActive: true, tenantId: "tenant-A", role: "superadmin" }) } as any,
      () => { ticks2++; }, () => { drops2++; }, 5);
    for (let i = 0; i < 10; i++) okTick();
    // The revalidating ticks now also re-ask the session-assurance gate (AC-04),
    // which reads the tenant session policy — wait for them rather than a fixed 30 ms.
    for (let w = 0; w < 300 && ticks2 + drops2 < 10; w++) await new Promise((r) => setTimeout(r, 10));
    ok(drops2 === 0 && ticks2 === 10, `a still-authorized viewer is never dropped and every frame is emitted (ticks ${ticks2}, drops ${drops2})`);
  }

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

  // ── L-01: the two streams the audit named, pinned to the SAME helper ─────────
  // ONE builder for both platform streams (liveLogBus.platformSseAuth), so the
  // two of them cannot drift — and everything it captures is server-derived.
  {
    const bldr = bus.slice(bus.indexOf("export function platformSseAuth"), bus.indexOf("export function revalidatingSseTick"));
    ok(bldr.length > 0, "liveLogBus exports platformSseAuth, the one context builder for a role-gated stream");
    ok(/sessionId:\s*req\?\.sessionID/.test(bldr) && /sessionStore:\s*req\?\.sessionStore/.test(bldr),
      "…reading the session id and store off the REQUEST (server-side, never client-supplied)");
    ok(/effectiveRoleOf:\s*\(dbRole\)\s*=>\s*effectiveRoleFor\(/.test(bldr),
      "…and re-running rbac.ts's own effective-role clamp against the CURRENT db role, not a second copy of it");
    const tick = bus.slice(bus.indexOf("export function revalidatingSseTick"));
    ok(/withSseSessionCheck\(auth, onTick, onDrop\)/.test(tick),
      "revalidatingSseTick revalidates through withSseSessionCheck on every Nth tick");
  }
  {
    // The platform-global ingest-metrics stream (cross-tenant EPS / queue depth
    // / drop totals), in routes.ts.
    const at = rt.indexOf("'/api/stream/ingest-metrics'");
    const metricsRoute = at > -1 ? rt.slice(at, at + 6000) : "";
    ok(at > -1, "/api/stream/ingest-metrics is registered");
    ok(/platformSseAuth\(req, "admin", \(id: string\) => storage\.getUser\(id\)[^,]*, DEFAULT_TENANT_ID, effectiveRoleFor\)/.test(metricsRoute),
      "the ingest-metrics stream builds its context through platformSseAuth with an ADMIN floor and a live storage.getUser re-read");
    ok(/revalidatingSseTick\(sseAuth, send, dropStream\)/.test(metricsRoute),
      "…and its interval is the revalidating tick, not a bare send");
    ok(/dropStream = \(\) => \{[^\n]*res\.end\(\)/.test(metricsRoute),
      "…whose invalid verdict ENDS the response rather than only skipping a frame");
  }
  {
    // The superadmin-only platform update stream, in updateService.ts.
    const us = read("server/updateService.ts");
    const at = us.indexOf('app.get("/api/system/update/stream"');
    const updRoute = at > -1 ? us.slice(at, at + 4000) : "";
    ok(at > -1, "/api/system/update/stream is registered");
    ok(/withSseSessionCheck\(\s*sseAuth,/.test(updRoute),
      "the update stream's heartbeat revalidates through withSseSessionCheck");
    ok(/platformSseAuth\(req, "superadmin", \(id: string\) => storage\.getUser\(id\)[^,]*, DEFAULT_TENANT_ID, effectiveRoleFor\)/.test(updRoute),
      "…keeping the SUPERADMIN floor for the life of the stream, from the same builder the metrics stream uses");
    ok(/dropStream\(/.test(updRoute) && /res\.end\(\)/.test(updRoute),
      "…and closes the stream on an invalid verdict");
  }

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  SSE session revalidation: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) { console.log("\nFailures:\n  - " + failures.join("\n  - ")); process.exit(1); }
  console.log("\n✅ SSE live streams drop on session revocation/deactivation/suspend/re-tenant and fail open on a blip — matching the WS path.");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
