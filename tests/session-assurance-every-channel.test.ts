/** ExSIEM — release regression test. */
/**
 * AC-04 / AC-05 — one session-assurance gate for HTTP, the /ws socket and SSE.
 *
 * AC-04: the WebSocket upgrade admitted any signed session naming a user. A
 * password-only session in an MFA-required tenant, a 13-hour-old native session
 * and an SSO session whose token had expired all opened /ws and received the
 * tenant's live broadcast; the periodic re-check only confirmed the session
 * still existed.
 *
 * AC-05: isAuthenticated read the tenant idle-timeout / IP-binding policy only on
 * the native branch; an OIDC/SAML session ignored both.
 *
 * What this drives (no mocks of the code under test):
 *   • the real isAuthenticated with SSO and native sessions under a primed tenant
 *     policy (idle 1 min + IP binding);
 *   • a real http server + the real wsManager (initialize → upgrade handler →
 *     authenticateFromSession → broadcastToTenant → revalidateSession) with an
 *     express-session MemoryStore and correctly signed cookies, connected to by a
 *     real `ws` client;
 *   • the real SSE revalidation (withSseSessionCheck).
 * Only storage.getUser is replaced (by an in-memory user table) and the session
 * policy cache is primed instead of read from Postgres. Set AC_GATE_DATABASE_URL
 * to a scratch database to have the policy written to / read from the real
 * tenant_session_policy table instead.
 *
 * Run: npx tsx tests/session-assurance-every-channel.test.ts
 */
import http from "node:http";
import type { AddressInfo } from "node:net";

process.env.DATABASE_URL = process.env.AC_GATE_DATABASE_URL || process.env.DATABASE_URL || "postgresql://gate:gate@127.0.0.1:1/gate_import_only";
process.env.SESSION_SECRET ??= "ac04-gate-session-secret-0123456789abcdef0123456789";
process.env.TRUSTED_PROXY_HOPS = "0"; // the socket peer IS the client in this harness
process.env.AUTH_USER_CACHE_TTL_MS = "0";

let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };

const TENANT = "t-ac-gate";
const HOUR = 3600_000;
const users: Record<string, any> = {
  "u-native": { id: "u-native", tenantId: TENANT, isActive: true, role: "analyst", mfaEnabled: false, email: "n@example.test" },
  "u-enrolled": { id: "u-enrolled", tenantId: TENANT, isActive: true, role: "analyst", mfaEnabled: true, email: "e@example.test" },
  "u-sso": { id: "u-sso", tenantId: TENANT, isActive: true, role: "analyst", mfaEnabled: false, email: "s@example.test" },
  "u-off": { id: "u-off", tenantId: TENANT, isActive: false, role: "analyst", mfaEnabled: false, email: "o@example.test" },
};
const nowSec = () => Math.floor(Date.now() / 1000);
const native = (extra: Record<string, unknown> = {}) => ({ nativeUserId: "u-native", loginAt: Date.now(), loginMethod: "password", ...extra });
const sso = (principal: Record<string, unknown> = {}, extra: Record<string, unknown> = {}) =>
  ({ passport: { user: { id: "u-sso", claims: { sub: "u-sso", email: "s@example.test" }, expires_at: nowSec() + 3600, ...principal } }, ...extra });

function fakeRes() {
  return {
    statusCode: 200, body: undefined as any,
    status(n: number) { this.statusCode = n; return this; },
    json(b: any) { this.body = b; return this; },
    set() { return this; }, setHeader() { /* */ },
  } as any;
}

async function main() {
  const { storage } = await import("../server/storage");
  (storage as any).getUser = async (id: string) => (users[id] ? { ...users[id] } : undefined);
  const sessionPolicy = await import("../server/sessionPolicy");
  const live = !!process.env.AC_GATE_DATABASE_URL;
  async function setPolicy(p: { idleTimeoutMinutes: number; ipBinding: boolean }) {
    sessionPolicy._resetSessionPolicyState();
    if (live) {
      const { db } = await import("../server/db");
      const { sql } = await import("drizzle-orm");
      await sessionPolicy.getSessionPolicy(TENANT); // ensures the table exists
      await db.execute(sql`INSERT INTO tenant_session_policy (tenant_id, idle_timeout_minutes, max_concurrent_sessions, ip_binding)
        VALUES (${TENANT}, ${p.idleTimeoutMinutes}, 0, ${p.ipBinding})
        ON CONFLICT (tenant_id) DO UPDATE SET idle_timeout_minutes = EXCLUDED.idle_timeout_minutes, ip_binding = EXCLUDED.ip_binding`);
      sessionPolicy._resetSessionPolicyState();
    } else {
      sessionPolicy._primeSessionPolicyForTest(TENANT, { ...p, maxConcurrentSessions: 0 });
    }
  }
  console.log(`(session policy source: ${live ? "live tenant_session_policy table" : "primed cache"})`);

  // ─────────────────────────────────────────────────────────────────────────
  console.log("\n=== AC-05: isAuthenticated applies the tenant policy to SSO sessions ===");
  const { isAuthenticated } = await import("../server/auth");
  async function http1(session: any, opts: { ip?: string; path?: string } = {}) {
    let destroyed = false, nexted = false;
    session.destroy = (cb: any) => { destroyed = true; cb?.(); };
    const principal = session.passport?.user;
    const req: any = {
      path: opts.path ?? "/api/logs", baseUrl: "", originalUrl: opts.path ?? "/api/logs", method: "GET",
      ip: opts.ip ?? "203.0.113.10", headers: {}, session, socket: {},
      user: principal, isAuthenticated: () => !!principal,
    };
    const res = fakeRes();
    await isAuthenticated(req, res, () => { nexted = true; });
    return { status: nexted ? 200 : res.statusCode, nexted, destroyed, body: res.body, session };
  }
  await setPolicy({ idleTimeoutMinutes: 1, ipBinding: true });
  let r = await http1(sso({}, { lastActivity: Date.now() - HOUR, boundIp: "203.0.113.10" }));
  ok(!r.nexted && r.status === 401 && r.destroyed && r.body?.sessionIdleTimeout, "SSO session idle for 1 h under a 1-min policy → 401 + session destroyed");
  r = await http1(sso({}, { lastActivity: Date.now(), boundIp: "203.0.113.10" }), { ip: "198.51.100.77" });
  ok(!r.nexted && r.status === 401 && r.destroyed && r.body?.sessionIpMismatch, "SSO session replayed from a different IP under IP binding → 401 + destroyed");
  r = await http1(sso({}, {}));
  ok(r.nexted && r.session.boundIp === "203.0.113.10" && typeof r.session.lastActivity === "number",
    "positive: a fresh SSO session is admitted and is bound + stamped like a native one");
  r = await http1(sso({}, { lastActivity: Date.now() - HOUR, boundIp: "203.0.113.10" }), { path: "/api/auth/logout" });
  ok(r.nexted, "logout stays reachable for an idle SSO session (it can always be ended)");
  r = await http1(native({ lastActivity: Date.now() - HOUR, boundIp: "203.0.113.10" }));
  ok(!r.nexted && r.status === 401 && r.body?.sessionIdleTimeout, "native parity: idle native session → 401 (unchanged)");
  r = await http1(native({ loginAt: Date.now() - 13 * HOUR }));
  ok(!r.nexted && r.status === 401, "native parity: 13-hour native session → 401 (absolute lifetime, now shared)");
  await setPolicy({ idleTimeoutMinutes: 0, ipBinding: false });
  r = await http1(sso({}, { lastActivity: Date.now() - HOUR }), { ip: "198.51.100.77" });
  ok(r.nexted, "positive: with no policy configured an SSO session is unaffected");

  // ─────────────────────────────────────────────────────────────────────────
  console.log("\n=== AC-04: the real /ws upgrade enforces the HTTP assurance gate ===");
  const expressSession = (await import("express-session")).default;
  const cookieSignature = (await import("cookie-signature")).default;
  const WebSocketClient = (await import("ws")).default;
  const { wsManager } = await import("../server/websocket");
  const store = new expressSession.MemoryStore();
  const secret = process.env.SESSION_SECRET!;
  const server = http.createServer((_q, s) => { s.statusCode = 404; s.end(); });
  wsManager.initialize(server, store, secret);
  server.listen(0, "127.0.0.1");
  await new Promise((res) => server.once("listening", res));
  const port = (server.address() as AddressInfo).port;
  let sidSeq = 0;
  async function putSession(sess: any): Promise<string> {
    const sid = `ac04-${++sidSeq}`;
    await new Promise<void>((res, rej) => store.set(sid, { cookie: { originalMaxAge: null } as any, ...sess }, (e: any) => e ? rej(e) : res()));
    return sid;
  }
  type Conn = { opened: boolean; status?: number; frames: any[]; closed: Promise<void>; isClosed: () => boolean; ws: any };
  async function connect(sid: string): Promise<Conn> {
    const cookieVal = "s:" + cookieSignature.sign(sid, secret);
    const ws = new WebSocketClient(`ws://127.0.0.1:${port}/ws`, { headers: { Cookie: `connect.sid=${encodeURIComponent(cookieVal)}` } });
    const frames: any[] = [];
    let closedFlag = false;
    const closed = new Promise<void>((res) => ws.on("close", () => { closedFlag = true; res(); }));
    ws.on("message", (d: any) => { try { frames.push(JSON.parse(String(d))); } catch { /* */ } });
    return await new Promise<Conn>((resolve) => {
      ws.on("unexpected-response", (_req: any, resp: any) => { resolve({ opened: false, status: resp.statusCode, frames, closed, isClosed: () => true, ws }); try { ws.terminate(); } catch { /* */ } });
      ws.on("error", () => resolve({ opened: false, frames, closed, isClosed: () => true, ws }));
      ws.on("open", () => {
        void (async () => {
          // wait for the server's "authenticated" frame (or a terminate)
          for (let i = 0; i < 50 && !frames.some((f) => f.type === "authenticated") && !closedFlag; i++) await new Promise((x) => setTimeout(x, 10));
          resolve({ opened: true, status: 101, frames, closed, isClosed: () => closedFlag, ws });
        })();
      });
    });
  }
  async function receivesBroadcast(c: Conn): Promise<boolean> {
    if (!c.opened || c.isClosed()) return false;
    const marker = `probe-${Math.random()}`;
    wsManager.broadcastToTenant(TENANT, "ac04-probe", { marker });
    for (let i = 0; i < 30; i++) {
      if (c.frames.some((f) => f.type === "ac04-probe" && f.payload?.marker === marker)) return true;
      await new Promise((x) => setTimeout(x, 10));
    }
    return false;
  }
  async function expectRefused(sess: any, label: string) {
    const c = await connect(await putSession(sess));
    ok(!c.opened && c.status === 401, `${label} → upgrade refused (${c.status ?? "no response"})`);
  }
  async function expectAdmitted(sess: any, label: string): Promise<Conn> {
    const c = await connect(await putSession(sess));
    ok(c.opened && await receivesBroadcast(c), `${label} → upgrade accepted and the tenant broadcast arrives`);
    return c;
  }

  try {
    await setPolicy({ idleTimeoutMinutes: 0, ipBinding: false });
    // Negative controls
    await expectRefused(native({ tenantMfaRequired: true }), "MFA-required tenant, password-only native session, user not enrolled (setup pending)");
    await expectRefused({ nativeUserId: "u-enrolled", loginAt: Date.now(), loginMethod: "password", tenantMfaRequired: true }, "MFA-required tenant, enrolled user, password step only (step-up pending)");
    await expectRefused({ pendingMfaUserId: "u-enrolled" }, "MFA-pending session (password accepted, second factor not yet presented)");
    await expectRefused(native({ loginAt: Date.now() - 13 * HOUR }), "native session past the 12-hour absolute lifetime");
    await expectRefused({ nativeUserId: "u-native" }, "native session with no loginAt stamp");
    await expectRefused(sso({ expires_at: 1 }), "SSO session whose token expired (expires_at=1)");
    await expectRefused(sso({ tenantMfaRequired: true, mfaAssurance: { satisfied: false, method: "none" } }), "SSO password-only login in an MFA-required tenant");
    await expectRefused({ nativeUserId: "u-off", loginAt: Date.now(), loginMethod: "password" }, "deactivated user");
    await setPolicy({ idleTimeoutMinutes: 1, ipBinding: false });
    await expectRefused(native({ lastActivity: Date.now() - HOUR }), "idle past the tenant's 1-minute idle timeout");
    await setPolicy({ idleTimeoutMinutes: 0, ipBinding: true });
    await expectRefused(native({ boundIp: "198.51.100.9" }), "IP-bound session opened from a different address");
    await expectRefused(native({}), "IP binding on, session never bound by an HTTP request (fail closed)");

    // Positive controls
    await expectAdmitted(native({ boundIp: "127.0.0.1" }), "IP-bound session from its bound address");
    await setPolicy({ idleTimeoutMinutes: 0, ipBinding: false });
    await expectAdmitted(native(), "fresh native session, no MFA policy");
    await expectAdmitted({ nativeUserId: "u-enrolled", loginAt: Date.now(), loginMethod: "password", tenantMfaRequired: true, mfaVerified: true }, "MFA-required tenant, second factor verified in session");
    await expectAdmitted(sso(), "valid SSO session");
    await expectAdmitted(sso({ tenantMfaRequired: true, mfaAssurance: { satisfied: true, method: "oidc-amr", value: "mfa" } }), "SSO session whose IdP asserted MFA in an MFA-required tenant");

    console.log("\n=== AC-04: a long-lived socket is re-checked against the CURRENT session ===");
    const serverClientFor = (userId: string) => [...((wsManager as any).wss.clients as Set<any>)].filter((c) => c.userId === userId && c.readyState === 1);
    async function lapse(mutate: (s: any) => void, label: string) {
      const sid = await putSession(native());
      const c = await connect(sid);
      ok(c.opened && await receivesBroadcast(c), `${label}: socket admitted first`);
      const sc = serverClientFor("u-native").find((x: any) => x.sessionId === sid);
      ok(sc && typeof sc.assuranceDeadline === "number" && Math.abs(sc.assuranceDeadline - (Date.now() + 12 * HOUR)) < 60_000,
        `${label}: the socket carries the session's 12-hour deadline`);
      const sess = await new Promise<any>((res) => store.get(sid, (_e: any, s: any) => res(s)));
      mutate(sess);
      await new Promise<void>((res) => store.set(sid, sess, () => res()));
      (wsManager as any).revalidateSession(sc);
      await Promise.race([c.closed, new Promise((x) => setTimeout(x, 1000))]);
      ok(c.isClosed() && c.frames.some((f) => f.type === "session_revoked"), `${label} → socket dropped with session_revoked`);
    }
    await lapse((s) => { s.loginAt = Date.now() - 13 * HOUR; }, "native 12-hour cap reached while connected");
    await lapse((s) => { s.tenantMfaRequired = true; }, "tenant MFA requirement now applies to the password-only session");
    await lapse((s) => { s.lastActivity = Date.now() - 2 * HOUR; sessionPolicy._primeSessionPolicyForTest(TENANT, { idleTimeoutMinutes: 30 }); }, "session went idle past the tenant policy");
    await setPolicy({ idleTimeoutMinutes: 0, ipBinding: false });
    {
      const sid = await putSession(native());
      const c = await connect(sid);
      const sc = serverClientFor("u-native").find((x: any) => x.sessionId === sid);
      (wsManager as any).revalidateSession(sc);
      await new Promise((x) => setTimeout(x, 150));
      ok(!c.isClosed() && await receivesBroadcast(c), "positive: a still-valid socket survives revalidation and keeps receiving");
      c.ws.close();
    }

    // ───────────────────────────────────────────────────────────────────────
    console.log("\n=== sibling: SSE stream revalidation asks the same questions ===");
    const { withSseSessionCheck } = await import("../server/liveLogBus");
    const decide = (sess: any, userId: string) => new Promise<string>((res) => withSseSessionCheck({
      sessionId: "sse", userId, tenantId: TENANT, defaultTenantId: "default", ip: "203.0.113.10",
      sessionStore: { get: (_s: string, cb: any) => cb(null, sess) },
      getUser: async (id: string) => users[id] ?? null,
    }, () => res("valid"), () => res("invalid")));
    ok(await decide(native(), "u-native") === "valid", "positive: a live native stream continues");
    ok(await decide(sso(), "u-sso") === "valid", "positive: a live SSO stream continues");
    ok(await decide(native({ loginAt: Date.now() - 13 * HOUR }), "u-native") === "invalid", "native stream past 12 h → dropped");
    ok(await decide(sso({ expires_at: 1 }), "u-sso") === "invalid", "SSO stream whose token expired → dropped");
    ok(await decide(native({ tenantMfaRequired: true }), "u-native") === "invalid", "stream whose tenant now requires MFA the session never proved → dropped");
    await setPolicy({ idleTimeoutMinutes: 0, ipBinding: true });
    ok(await decide(native({ boundIp: "198.51.100.9" }), "u-native") === "invalid", "IP-bound session streaming from another address → dropped");
    ok(await decide(native({ boundIp: "203.0.113.10" }), "u-native") === "valid", "positive: IP-bound session streaming from its bound address continues");
  } finally {
    wsManager.shutdown();
    server.close();
  }

  console.log(`\n  session assurance on every channel: ${passed} passed, ${failed} failed`);
  process.exit(failed > 0 ? 1 : 0);
}
main().catch((e) => { console.error(e); process.exit(1); });
