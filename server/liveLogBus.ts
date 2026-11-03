/**
 * Live Log Bus — SSE-based real-time log streaming
 *
 * Publishers call `publishLog(tenantId, entry)` when a log is written.
 * Consumers connect to GET /api/logs/live and receive a JSON stream.
 * Each SSE connection is filtered to the authenticated tenant.
 *
 * #StumpIndustriesLLC;)
 */

import { EventEmitter } from "events";
import type { Response } from "express";
import { createChildLogger } from "./logger";
// ./lib/roleRank, NOT ./rbac: rbac imports ./db, module imports hoist, and this
// module is on the ingest hot path. Importing the ladder from rbac made two
// DB-free gates throw "DATABASE_URL must be set" on CI.
import { roleAtLeast, type Role } from "./lib/roleRank";
import { evaluateStreamSessionAssurance } from "./sessionGate";

const busLog = createChildLogger("live-log-bus");

export interface LiveLogEntry {
  id?: string;
  timestamp: string;
  level: string;
  category: string;
  source: string;
  message: string;
  sourceIp?: string;
  tenantId: string;
  /**
   * The ingest gate's security score, when the path that produced this entry
   * computed one (syslog's worker scoring). Carried so the live tail can offer
   * threat-level filtering; absent on paths that do not score (agents, OTLP,
   * HEC), and a filter on it treats absent as 0 — stated in the UI rather than
   * inventing a number.
   */
  score?: number;
  /**
   * The log source TYPE: the vendor parser that recognized this event
   * (iptables, dovecot, sophos-central, …), falling back to the transport
   * agent type (syslog, agent, otlp) when no format parser matched. This is
   * how an analyst tells a firewall line from a mail server line at a glance.
   */
  sourceType?: string;
}

// Per-tenant emitters — avoids cross-tenant data leakage
const tenantEmitters = new Map<string, EventEmitter>();

// SSE session revalidation. An SSE stream is a single long-lived HTTP request, so
// `isAuthenticated` runs ONCE at connect and never again — a logged-out / deactivated
// / session-revoked user would keep receiving their tenant's live feed until they
// close the tab. The WebSocket layer already re-checks the backing session on its
// heartbeat (websocket.ts revalidateSession); this is the SSE analog so the two
// channels enforce session revocation identically. Bounds stale exposure to one
// heartbeat interval.
/** Same shape the WS layer uses (websocket.ts sessionUserId); duplicated to avoid an import cycle. */
export function sessionUserId(data: any): string | undefined {
  return data?.user?.id
    || data?.passport?.user?.id
    || data?.passport?.user?.claims?.sub
    || data?.nativeUserId
    || undefined;
}

export interface SseAuth {
  sessionId?: string;
  userId?: string;
  sessionStore?: any;
  // Connect-time tenant the stream is bound to. When set alongside getUser, the
  // revalidation ALSO re-derives the user's CURRENT active-status + tenant from the
  // DB (see sseUserStateInvalid) so a suspended or RE-TENANTED user is dropped —
  // the SSE analog of the WS revalidateSession/socketDropReasonForUserState check.
  // A tenant change does NOT revoke sessions (only role/isActive change does), so
  // the session-existence check alone would let a re-tenanted user keep streaming
  // their OLD tenant's live feed — a cross-tenant leak. Optional so the pure
  // session-existence behavior (and its tests) are unchanged when omitted.
  tenantId?: string;
  defaultTenantId?: string;
  getUser?: (id: string) => Promise<{ id?: string; isActive?: boolean | null; tenantId?: string | null; role?: string | null } | null | undefined>;
  /**
   * The minimum role the stream needs to STAY open. Session existence is not
   * enough for a privileged stream: demoting a superadmin does not revoke their
   * session, so `/api/system/update/stream` would keep showing the platform's
   * self-update output to someone who can no longer trigger one (audit L-01).
   * Requires `getUser` — the role is re-read from the database, never from the
   * connect-time principal, which is exactly the value that went stale.
   */
  requiredRole?: Role;
  /**
   * The connect-time request's own clamp, applied to the CURRENT database role.
   * `effectiveRoleFor` reads `req.user.role` plus the tenant-switch headers, so
   * a switched MSSP request is clamped to analyst; a stream opened under such a
   * request must keep being judged that way. Callers pass a closure over the
   * connect-time request so the clamp is rbac.ts's, not a second copy of it.
   * Omitted, the database role is used as-is.
   */
  effectiveRoleOf?: (dbRole: string | null | undefined) => Role;
  /** The connect-time client address (req.ip), for tenant IP-binding policy. */
  ip?: string;
}

/** True when a live SSE stream must be dropped given the user's CURRENT db state vs
 *  the (userId, tenantId) fixed at connect. Pure + exported so the policy is unit-
 *  testable without a store or DB. Mirrors websocket.ts socketDropReasonForUserState:
 *    - user row gone       → drop (deleted)
 *    - isActive === false  → drop (suspended)
 *    - current tenant moved → drop (re-tenanted; else it streams the OLD tenant's feed)
 *  A NULL db tenant resolves to defaultTenantId, matching the connect-time derivation. */
export function sseUserStateInvalid(
  connectTenantId: string | undefined,
  dbUser: { id?: string; isActive?: boolean | null; tenantId?: string | null } | null | undefined,
  defaultTenantId: string,
): boolean {
  if (!dbUser) return true;                       // deleted
  if (dbUser.isActive === false) return true;     // suspended
  const currentTenant = dbUser.tenantId || defaultTenantId;
  if (connectTenantId && currentTenant !== connectTenantId) return true; // re-tenanted
  return false;
}

/**
 * True when a live stream may no longer hold its privilege, given the user's
 * CURRENT database row. Pure + exported so the policy is unit-testable without a
 * store or a DB. A missing role reads as `viewer` — the same fail-closed default
 * `effectiveRoleFor` uses — so a NULL column cannot hold a superadmin stream open.
 */
export function sseRoleInvalid(
  auth: Pick<SseAuth, "requiredRole" | "effectiveRoleOf"> | undefined,
  dbUser: { role?: string | null } | null | undefined,
): boolean {
  const required = auth?.requiredRole;
  if (!required) return false;
  const raw = dbUser?.role ?? undefined;
  const effective = auth?.effectiveRoleOf ? auth.effectiveRoleOf(raw) : ((raw ?? "viewer") as Role);
  return !roleAtLeast(effective, required);
}

/** Re-check an SSE stream's backing session, then branch. Calls onValid when the
 *  session still exists and (if a connect-time userId was captured) still maps to the
 *  same user; onInvalid when it's gone / no longer authenticated / user changed. When
 *  auth carries { getUser, userId, tenantId } it ALSO re-derives the user's current
 *  active-status + tenant from the DB and drops on suspend / re-tenant (parity with
 *  the WS revalidateSession). With no recoverable session id or store (e.g. dev without
 *  a session store) it can't revalidate, so it fails OPEN to onValid — matching the WS
 *  path, which no-ops the same case. A transient store OR db error also keeps the stream
 *  open (don't drop on a blip). */
export function withSseSessionCheck(auth: SseAuth | undefined, onValid: () => void, onInvalid: () => void): void {
  const store = auth?.sessionStore, sid = auth?.sessionId;
  if (!store || !sid || typeof store.get !== "function") { onValid(); return; }
  store.get(sid, (err: any, sess: any) => {
    if (err) { onValid(); return; }                       // transient blip → keep open
    // Passport serialises SSO logins as session.passport.user; nothing writes
    // session.user, so the old (user?.id || nativeUserId) read was undefined
    // for every OIDC/SAML user and their live tail died on the first heartbeat.
    const uid = sess && sessionUserId(sess);
    if (!sess || !uid || (auth!.userId && uid !== auth!.userId)) { onInvalid(); return; }
    // Session still authenticates the same user. Defense-in-depth: re-derive the
    // user's CURRENT active-status + tenant from the DB when the caller wired it in,
    // so a suspended / re-tenanted user (whose session was NOT revoked) is dropped
    // instead of streaming stale-privilege / cross-tenant live data until disconnect.
    // `tenantId` is what a tenant-scoped stream binds to; a PLATFORM stream
    // (update output, platform-wide ingest metrics) has no tenant of its own but
    // still needs the deleted/suspended and role-loss re-checks, so a declared
    // requiredRole is an equally good reason to run them.
    if (auth!.getUser && auth!.userId && (auth!.tenantId || auth!.requiredRole)) {
      auth!.getUser(auth!.userId)
        .then(async (dbUser) => {
          if (sseUserStateInvalid(auth!.tenantId, dbUser, auth!.defaultTenantId || "default")) { onInvalid(); return; }
          if (sseRoleInvalid(auth, dbUser)) { onInvalid(); return; }
          // The same assurance questions isAuthenticated asks (AC-04 sibling):
          // native 12 h cap / SSO token validity, tenant MFA gate, tenant idle /
          // IP-binding policy — re-asked on the CURRENT session, because an SSE
          // stream is one request that outlives all of them. An evaluation
          // error closes the stream (fail closed; EventSource reconnects
          // through isAuthenticated).
          let verdict;
          try {
            verdict = await evaluateStreamSessionAssurance({
              session: sess, dbUser, tenantId: (dbUser as any)?.tenantId || auth!.defaultTenantId || "default",
              ip: auth!.ip, path: "/api/stream",
            });
          } catch { onInvalid(); return; }
          if (verdict) onInvalid(); else onValid();
        })
        .catch(() => { onValid(); });                     // db blip → keep open
      return;
    }
    onValid();
  });
}

/**
 * The revalidation context for a PLATFORM stream — one that is gated on a role
 * rather than scoped to a tenant (`/api/system/update/stream`,
 * `/api/stream/ingest-metrics`). Built here so the two of them cannot drift
 * apart, and so nothing about it comes from the client:
 *
 *   • the signed session id and the session store, straight off the request;
 *   • the user id passport (or the native login) put in the session;
 *   • the connect-time tenant, so a re-tenanted user is dropped;
 *   • the role floor the route's middleware enforced at connect, re-checked
 *     against the user's CURRENT database row — and clamped by rbac.ts's own
 *     `effectiveRoleFor` under the connect-time request, so a switched MSSP
 *     request keeps being judged the way it was admitted.
 *
 * `getUser` and `defaultTenantId` are parameters rather than imports: this
 * module is on the ingest hot path and must not pull the storage layer in.
 */
export function platformSseAuth(
  req: any,
  requiredRole: Role,
  getUser: (id: string) => Promise<any>,
  defaultTenantId: string,
  effectiveRoleFor: (req: any) => Role,
): SseAuth {
  return {
    sessionId: req?.sessionID,
    userId: sessionUserId(req?.session) ?? req?.user?.id,
    sessionStore: req?.sessionStore,
    ip: req?.ip,
    tenantId: req?.user?.tenantId || defaultTenantId,
    defaultTenantId,
    getUser,
    requiredRole,
    effectiveRoleOf: (dbRole) => effectiveRoleFor({ ...req, user: { ...(req?.user ?? {}), role: dbRole ?? undefined } }),
  };
}

/**
 * An interval callback that does the stream's work, and every `everyNth` tick
 * revalidates first — the shape the threat-map stream established, so a 2 s
 * telemetry feed costs one session-store read every ~10 s rather than five a
 * second. `onDrop` is called when the stream may no longer continue.
 */
export function revalidatingSseTick(auth: SseAuth, onTick: () => void, onDrop: () => void, everyNth = 5): () => void {
  let ticks = 0;
  return () => {
    if (++ticks % everyNth !== 0) { onTick(); return; }
    withSseSessionCheck(auth, onTick, onDrop);
  };
}

// Per-tenant SSE connection cap (the WS layer caps at 50/tenant; the SSE layer had
// no equivalent, so one user could hold hundreds of long-lived /api/logs/live streams
// — each an interval + up to 8 MB of buffer — amplifying memory/timers on the shared
// process). Reject past the cap.
const MAX_SSE_PER_TENANT = parseInt(process.env.MAX_SSE_PER_TENANT ?? "50", 10);
const sseCountByTenant = new Map<string, number>();
// …and per user: the tenant cap alone let one analyst with 50 open
// EventSources lock every tenant-mate out of the live tail.
export const MAX_SSE_PER_USER = parseInt(process.env.MAX_SSE_PER_USER ?? "5", 10);
const sseCountByUser = new Map<string, number>();

function getEmitter(tenantId: string): EventEmitter {
  let emitter = tenantEmitters.get(tenantId);
  if (!emitter) {
    emitter = new EventEmitter();
    emitter.setMaxListeners(200);
    tenantEmitters.set(tenantId, emitter);
    // A tenant just gained its first subscriber ON THIS WORKER. Tell the primary
    // so ingest running on other workers stops short-circuiting this tenant.
    reportLocalSubscriptions();
  }
  return emitter;
}

/** Deliver to THIS process's subscribers. Never relays — see publishLog. */
function emitLocal(tenantId: string, entry: LiveLogEntry): void {
  const emitter = tenantEmitters.get(tenantId);
  if (emitter && emitter.listenerCount("log") > 0) {
    // Serialize ONCE per published log, not once per subscriber: each handler
    // used to JSON.stringify the same entry, so K viewers cost K serializations
    // per ingested log at ingest rate. Handlers still get the entry object for
    // filter evaluation, and write the shared pre-serialized string.
    emitter.emit("log", entry, JSON.stringify(entry));
  }
}

/**
 * Called by batchLogWriter / realtimePipeline after each log insert.
 *
 * Delivers locally AND to sibling workers. Production runs a primary plus N
 * workers, and the emitters above are per-PROCESS: an SSE subscription attached
 * to worker A could never receive a publish from ingest running on worker B —
 * separate heaps, separate maps, no shared listeners. The Build 47 audit
 * ingested a real event through the authenticated production path, got
 * `{"accepted":1,"dropped":0}`, and watched the page sit at "LIVE — Events
 * Received: 0" indefinitely. A green LIVE badge over an empty pane during active
 * triage is worse than a visibly broken stream, because the analyst believes
 * they are watching. With six workers the tail was empty roughly 5 times in 6,
 * and appeared to work only when ingest and the viewer happened to share a
 * worker — which also made it look intermittent rather than broken.
 *
 * Fan-out uses the same primary-relay path WS_BROADCAST already uses
 * (cluster.ts): the producing worker delivers locally, ships one message to the
 * primary, and the primary forwards to every OTHER worker, which apply it
 * locally and never re-relay. That is what makes delivery EXACTLY once — a
 * naive rebroadcast that echoed back to the origin would double-deliver to the
 * viewer sharing a worker with ingest.
 */
export function publishLog(tenantId: string, entry: LiveLogEntry): void {
  emitLocal(tenantId, entry);
  relayToSiblings(tenantId, entry);
}

// ── Cross-worker fan-out ─────────────────────────────────────────────────────

const LIVE_LOG_RELAY = "LIVE_LOG_PUBLISH";
const LIVE_LOG_SUBS = "LIVE_LOG_SUBSCRIBERS";

function relayToSiblings(tenantId: string, entry: LiveLogEntry): void {
  // Only worth the IPC hop when someone on ANOTHER worker is listening. The
  // local delivery already happened above.
  if (!process.send || remoteSubscribedTenants.size === 0) return;
  if (!remoteSubscribedTenants.has(tenantId)) return;
  try {
    process.send({ type: LIVE_LOG_RELAY, tenantId, entry });
  } catch {
    /* primary gone / channel closed — local delivery already happened */
  }
}

// Tenants with at least one SSE subscriber on some OTHER worker, as last
// reported by the primary. Publishing decisions have to be CLUSTER-wide now:
// the "is anyone watching" short-circuit below is what makes ingest cheap when
// nobody is, and if it stayed process-local it would discard exactly the
// publishes this fan-out exists to deliver.
let remoteSubscribedTenants = new Set<string>();

/** Worker → primary: this worker's currently subscribed tenants. */
function reportLocalSubscriptions(): void {
  if (!process.send) return;
  try {
    process.send({ type: LIVE_LOG_SUBS, tenants: Array.from(tenantEmitters.keys()) });
  } catch {
    /* primary gone */
  }
}

/** Primary → worker: the tenants OTHER workers are subscribed to. */
export function applyRemoteSubscriptions(tenants: string[]): void {
  remoteSubscribedTenants = new Set(tenants);
}

/** Primary → worker: a sibling published; deliver locally, never re-relay. */
export function applyRelayedPublish(tenantId: string, entry: LiveLogEntry): void {
  emitLocal(tenantId, entry);
}

if (typeof process !== "undefined" && typeof process.on === "function") {
  process.on("message", (msg: any) => {
    if (msg?.type === LIVE_LOG_RELAY && msg.tenantId && msg.entry) {
      applyRelayedPublish(String(msg.tenantId), msg.entry as LiveLogEntry);
    } else if (msg?.type === LIVE_LOG_SUBS && Array.isArray(msg.tenants)) {
      applyRemoteSubscriptions(msg.tenants.map(String));
    }
  });
}

/**
 * Is ANY tenant streaming live logs right now?
 *
 * Exists so callers can skip BUILDING an entry they would only throw away.
 * publishLog discards a non-subscribed entry, but the caller has already paid to
 * construct it — and on the ingest flush path that meant one object allocation
 * and one Date.toISOString() per log, per batch, forever, with nobody watching.
 * The steady state of a SIEM is that nobody is watching the live tail.
 *
 * An emitter is deleted when its last listener leaves (see unsubscribe), so an
 * empty map means no subscribers. It is an OVER-approximation in the safe
 * direction: it can briefly be true with zero listeners, which costs a wasted
 * build, never a dropped publish.
 */
export function hasAnyLiveLogSubscribers(): boolean {
  // Cluster-wide. A process-local answer here would re-create the very defect
  // the fan-out fixes: the ingest worker would skip BUILDING the entry because
  // nobody on ITS process is watching, and the viewer on another worker would
  // still see nothing.
  return tenantEmitters.size > 0 || remoteSubscribedTenants.size > 0;
}

/** Exactly the predicate publishLog applies, exposed so it can be checked first. */
export function hasLiveLogSubscribers(tenantId: string): boolean {
  const emitter = tenantEmitters.get(tenantId);
  if (!!emitter && emitter.listenerCount("log") > 0) return true;
  return remoteSubscribedTenants.has(tenantId);
}

/** Attach an SSE response to receive logs for a tenant */
export function subscribeLiveLogs(
  tenantId: string | null,
  res: Response,
  opts: {
    /** One level, or a comma list ("error,warn"). "warning" normalizes to "warn". */
    levelFilter?: string;
    categoryFilter?: string;
    /** Matches message, source, or sourceIp (case-insensitive substring). */
    searchFilter?: string;
    /** Comma-separated terms; an entry matching ANY of them is suppressed. */
    excludeFilter?: string;
    /** Threat-level floor: entries whose score (absent = 0) is below this are hidden. */
    minScore?: number;
    /** One source type, or a comma list ("iptables,dovecot"). Exact match, case-insensitive. */
    sourceTypeFilter?: string;
  },
  auth?: SseAuth
): () => void {
  // Parse the filter vocabulary ONCE per subscription, not per entry — the
  // handler below runs at ingest rate for every connected client.
  const levelSet = opts.levelFilter
    ? new Set(opts.levelFilter.split(",").map((l) => {
        const t = l.trim().toLowerCase();
        return t === "warning" ? "warn" : t;
      }).filter(Boolean))
    : null;
  const excludeTerms = opts.excludeFilter
    ? opts.excludeFilter.toLowerCase().split(",").map((t) => t.trim()).filter(Boolean)
    : [];
  const minScore = Number.isFinite(opts.minScore) ? (opts.minScore as number) : undefined;
  const sourceTypeSet = opts.sourceTypeFilter
    ? new Set(opts.sourceTypeFilter.toLowerCase().split(",").map((t) => t.trim()).filter(Boolean))
    : null;
  // B48-UI-P1-03: a stream that CANNOT deliver must say so instead of sitting
  // green-and-silent. Two such configurations exist:
  //   • the superadmin "all tenants" aggregate view — publishes are keyed by a
  //     real tenant id, so a null-tenant emitter would never receive anything;
  //   • SYSLOG_FAST_LANE=true — the batch writer skips live-log publication
  //     entirely in that mode (its documented 500K-EPS configuration).
  // Both used to present a connected EventSource that never spoke. Each now
  // announces itself with an explicit `status` SSE event the page renders.
  const fastLane = process.env.SYSLOG_FAST_LANE === "true";
  if (tenantId === null) {
    res.setHeader("Content-Type", "text/event-stream");
    res.setHeader("Cache-Control", "no-cache");
    res.setHeader("Connection", "keep-alive");
    res.setHeader("X-Accel-Buffering", "no");
    res.flushHeaders();
    try {
      res.write(`event: status\ndata: ${JSON.stringify({
        live: false,
        reason: "all_tenants",
        message: "Live Logs streams one tenant at a time — select a specific tenant to start the live tail.",
      })}\n\n`);
    } catch { /* socket gone */ }
    const hb = setInterval(() => { try { res.write(": heartbeat\n\n"); } catch { try { res.end(); } catch { /* closing */ } } }, 15_000);
    let closed = false;
    return () => { if (!closed) { closed = true; clearInterval(hb); } };
  }

  // Enforce the per-tenant connection cap before committing to an SSE stream.
  const current = sseCountByTenant.get(tenantId) ?? 0;
  if (current >= MAX_SSE_PER_TENANT) {
    try { res.status(429).json({ error: "too_many_live_streams", message: `Max ${MAX_SSE_PER_TENANT} concurrent live-log streams per tenant.` }); } catch { /* headers may be sent */ }
    return () => {}; // no-op teardown
  }
  const sseUser = auth?.userId;
  if (sseUser) {
    const perUser = sseCountByUser.get(sseUser) ?? 0;
    if (perUser >= MAX_SSE_PER_USER) {
      try { res.status(429).json({ error: "too_many_live_streams", message: `Max ${MAX_SSE_PER_USER} concurrent live-log streams per user.` }); } catch { /* headers may be sent */ }
      return () => {};
    }
    sseCountByUser.set(sseUser, perUser + 1);
  }
  sseCountByTenant.set(tenantId, current + 1);

  const emitter = getEmitter(tenantId);

  res.setHeader("Content-Type", "text/event-stream");
  res.setHeader("Cache-Control", "no-cache");
  res.setHeader("Connection", "keep-alive");
  res.setHeader("X-Accel-Buffering", "no");
  res.flushHeaders();

  // Announce whether this stream can actually deliver (see the block above).
  try {
    res.write(`event: status\ndata: ${JSON.stringify(fastLane
      ? {
          live: false,
          reason: "fast_lane",
          message: "SYSLOG_FAST_LANE is enabled on this deployment: the ingest path skips live-log publication, so this stream will not receive events.",
        }
      : { live: true })}\n\n`);
  } catch { /* socket gone — close handlers will fire */ }

  // Send a heartbeat every 15s to keep connection alive through proxies. Guard the
  // write — a dead socket surfacing an error here (not a close event) would otherwise
  // throw EPIPE out of the timer. res.end() cascades to the route's close handler
  // (unsubscribe → clearInterval).
  const heartbeat = setInterval(() => {
    const write = () => { try { res.write(": heartbeat\n\n"); } catch { try { res.end(); } catch { /* already closing */ } } };
    // Revalidate the session each heartbeat: if it was revoked/deactivated, end the
    // stream instead of keeping the tenant's live log tail flowing to an ex-user.
    withSseSessionCheck(auth, write, () => { try { res.end(); } catch { /* already closing */ } });
  }, 15_000);

  // Outbound backpressure. publishLog fires on every flushed log (100K+ EPS by
  // design), so a slow/backgrounded reader that never drains would make Node
  // buffer frames in process memory without bound — one authenticated client
  // could push the shared heap toward OOM for all tenants. Mirror the WS path's
  // safeSend guard: shed frames while the socket is backed up, and hard-cap the
  // buffered bytes (terminating a hopelessly-slow consumer).
  let paused = false;
  const MAX_BUFFERED_BYTES = 8 * 1024 * 1024;
  const handler = (entry: LiveLogEntry, serialized: string) => {
    // Apply filters (against the entry object; the pre-serialized string from
    // publishLog is shared by every subscriber, so no per-subscriber stringify)
    if (levelSet && !levelSet.has(entry.level === "warning" ? "warn" : entry.level)) return;
    if (opts.categoryFilter && entry.category !== opts.categoryFilter) return;
    if (minScore !== undefined && (entry.score ?? 0) < minScore) return;
    if (sourceTypeSet && !sourceTypeSet.has((entry.sourceType ?? "").toLowerCase())) return;
    if (opts.searchFilter) {
      const q = opts.searchFilter.toLowerCase();
      if (!entry.message?.toLowerCase().includes(q) &&
          !entry.source?.toLowerCase().includes(q) &&
          !entry.sourceIp?.toLowerCase().includes(q)) return;
    }
    if (excludeTerms.length) {
      const hay = `${entry.message ?? ""}\u0000${entry.source ?? ""}\u0000${entry.sourceIp ?? ""}`.toLowerCase();
      for (const t of excludeTerms) if (hay.includes(t)) return;
    }
    if (paused) return; // drop frames while the client drains (live tail is lossy by nature)
    if ((res.writableLength ?? 0) > MAX_BUFFERED_BYTES) {
      try { res.end(); } catch { /* already closing */ }
      return;
    }
    let ok = true;
    try {
      ok = res.write(`data: ${serialized}\n\n`);
    } catch {
      try { res.end(); } catch { /* already closing */ }
      return;
    }
    if (!ok) {
      paused = true;
      res.once("drain", () => { paused = false; });
    }
  };

  emitter.on("log", handler);
  busLog.debug("Live log subscriber attached", { tenantId, listeners: emitter.listenerCount("log") });

  // The caller wires this teardown onto BOTH req.on("close") and res.on("close"),
  // so it fires twice per disconnect. It MUST be idempotent: a second run that
  // recomputed listenerCount on the (now-detached) emitter could see 0 and delete
  // a DIFFERENT, newer emitter created for a same-tenant reconnect in between —
  // silently killing live-log delivery for that new subscriber. Guard with a
  // once-flag, and only delete the map entry if it still points at THIS emitter.
  let closed = false;
  return () => {
    if (closed) return;
    closed = true;
    // Release this connection's slot in the per-tenant cap.
    const c = (sseCountByTenant.get(tenantId) ?? 1) - 1;
    if (c <= 0) sseCountByTenant.delete(tenantId); else sseCountByTenant.set(tenantId, c);
    if (sseUser) {
      const u = (sseCountByUser.get(sseUser) ?? 1) - 1;
      if (u <= 0) sseCountByUser.delete(sseUser); else sseCountByUser.set(sseUser, u);
    }
    clearInterval(heartbeat);
    emitter.off("log", handler);
    const remaining = emitter.listenerCount("log");
    busLog.debug("Live log subscriber detached", { tenantId, listeners: remaining });
    // Garbage-collect tenant emitters that have no remaining subscribers.
    // Without this, every tenant that ever opened a live-logs panel keeps
    // an EventEmitter alive forever in tenantEmitters — small-but-real leak
    // for MSSP installs that cycle through many tenants over the lifetime
    // of a server process.
    if (remaining === 0 && tenantEmitters.get(tenantId) === emitter) {
      tenantEmitters.delete(tenantId);
      // Last subscriber for this tenant on this worker left — re-report so the
      // other workers stop paying to build and relay entries nobody reads.
      reportLocalSubscriptions();
    }
  };
}

/** Total active subscribers across all tenants */
export function liveSubscriberCount(): number {
  let total = 0;
  for (const emitter of tenantEmitters.values()) {
    total += emitter.listenerCount("log");
  }
  return total;
}
