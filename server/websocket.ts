import { WebSocketServer, WebSocket } from "ws";
import { createChildLogger } from "./logger";
const wsLog = createChildLogger("websocket");
import type { Server } from "http";
import type { IncomingMessage } from "http";
import type { Duplex } from "stream";
import expressSession, { Store as SessionStore } from "express-session";
import cookie from "cookie";
import cookieSignature from "cookie-signature";
import { storage } from "./storage";
import { DEFAULT_TENANT_ID } from "@shared/schema";
import { evaluateStreamSessionAssurance, sessionAssuranceDeadline, upgradeClientIp } from "./sessionGate";

interface WebSocketClient extends WebSocket {
  userId?: string;
  tenantId?: string;
  isAlive?: boolean;
  authenticated?: boolean;
  // Backing session id, retained so the heartbeat can periodically re-check
  // that the session still exists / still authenticates the same user, and
  // terminate the socket otherwise (logout / admin session-revoke).
  sessionId?: string;
  // Consecutive frames refused by the per-client rate limit; reset on any
  // accepted frame, closes the socket past MAX_OVER_LIMIT_STRIKES.
  overLimitStrikes?: number;
  // Trust-proxy-aware client address at upgrade, for tenant IP-binding policy.
  clientIp?: string;
  // When the backing session stops satisfying its lifetime gate (AC-04).
  assuranceDeadline?: number;
}

interface BroadcastMessage {
  type: string;
  payload: any;
  tenantId?: string;
  timestamp: string;
}

type SessionData = {
  user?: {
    id?: string;
    tenantId?: string;
  };
  // OIDC / SAML logins are serialized by Passport under session.passport.user
  // (the app's own revocation SQL reads sess->'passport'->'user'). Nothing in
  // the server ever writes a top-level session.user, so a socket check that
  // read only that field rejected every SSO session with 401 — fail-closed, but
  // it silently cost SSO users the live alert feed.
  passport?: {
    user?: {
      id?: string;
      tenantId?: string;
      claims?: { sub?: string };
    };
  };
  // Native (username/password) auth stores the user ID here instead of user.id
  nativeUserId?: string;
};

/** The authenticated user id a session carries, whichever login path wrote it. */
export function sessionUserId(data: SessionData | null | undefined): string | undefined {
  return data?.user?.id
    || data?.passport?.user?.id
    || data?.passport?.user?.claims?.sub
    || data?.nativeUserId
    || undefined;
}

class WebSocketManager {
  private wss: WebSocketServer | null = null;
  private clients: Map<string, Set<WebSocketClient>> = new Map();
  private heartbeatInterval: NodeJS.Timeout | null = null;
  private sessionStore: SessionStore | null = null;
  private sessionSecret: string = "";
  private clientSubCount = new WeakMap<WebSocketClient, number>();
  private clientMsgTimestamps = new WeakMap<WebSocketClient, number[]>();
  private static readonly MAX_SUBS_PER_CLIENT = 50;
  private static readonly MAX_MSG_PER_10S = 100;
  private static readonly MAX_OVER_LIMIT_STRIKES = 50;
  // Outbound backpressure cap. Inbound is bounded (maxPayload + rate limit) but
  // outbound was not: a client that reads its socket slowly (or stalls) makes the
  // ws lib buffer frames in server memory at up to ingest/broadcast rate. Since
  // the process is shared across tenants, one slow authenticated reader could OOM
  // everyone. Terminate any socket whose kernel+lib send backlog exceeds this.
  private static readonly MAX_BUFFERED_BYTES = 4 * 1024 * 1024; // 4 MB

  /** Send only if the socket is open and not backlogged; terminate a slow reader
   *  so its unbounded send-buffer can't exhaust process memory. */
  private safeSend(client: WebSocketClient, messageStr: string): void {
    if (client.readyState !== WebSocket.OPEN) return;
    if (client.bufferedAmount > WebSocketManager.MAX_BUFFERED_BYTES) {
      wsLog.warn(`Terminating WS client: send backlog ${client.bufferedAmount}B exceeds cap`);
      client.terminate();
      return;
    }
    client.send(messageStr);
  }

  initialize(server: Server, sessionStore?: SessionStore, sessionSecret?: string) {
    this.wss = new WebSocketServer({ noServer: true, maxPayload: 64 * 1024 }); // 64 KB max
    this.sessionStore = sessionStore || null;
    this.sessionSecret = sessionSecret || "";
    
    server.on("upgrade", (request: IncomingMessage, socket: Duplex, head: Buffer) => {
      // Guard the raw pre-handshake socket immediately. On 'upgrade' Node hands us
      // an unmanaged socket with NO 'error' listener, and ws only attaches its own
      // inside handleUpgrade — which runs AFTER the awaited checkSessionAuth() below.
      // If the client resets the connection during that async auth window
      // (ECONNRESET/EPIPE — a closed browser tab, a flaky mobile reconnect, an L4/L7
      // health check), the socket would emit 'error' with no listener → Node throws
      // → uncaughtException → the worker exits. Over hours of real client churn that
      // is a statistical certainty. A no-op destroy guard makes it a non-event.
      socket.on("error", () => { try { socket.destroy(); } catch { /* already gone */ } });

      // The URL parse runs BEFORE authentication. `new URL()` throws on any
      // Host header Node accepts but WHATWG rejects (`x:99999`, `a b`, `[::1`),
      // and a throw here escapes the 'upgrade' emitter to uncaughtException —
      // which exits the worker for anything that is not a socket reset. One
      // raw unauthenticated request per worker kill. The base host is
      // irrelevant to the pathname check, so parse against a fixed one.
      let url: URL;
      try {
        url = new URL(request.url || "", "http://placeholder.invalid");
      } catch {
        socket.write("HTTP/1.1 400 Bad Request\r\n\r\n");
        socket.destroy();
        return;
      }

      if (url.pathname !== "/ws") {
        socket.write("HTTP/1.1 404 Not Found\r\n\r\n");
        socket.destroy();
        return;
      }

      // Origin check (anti-CSWSH). The session cookie is SameSite=Lax + HttpOnly,
      // so a script-initiated cross-site handshake already fails auth today — but
      // that is the ONLY thing standing between a malicious page and the victim's
      // live tenant feed. Reject a mismatched Origin outright so the defense
      // survives any future cookie loosening (e.g. SameSite=None for embedding).
      // Same-origin requests (and non-browser clients that send no Origin) pass.
      const origin = request.headers.origin;
      if (origin) {
        const allowed = (process.env.ALLOWED_ORIGINS || "")
          .split(",").map((s) => s.trim()).filter(Boolean);
        let ok = false;
        try { ok = new URL(origin).host === request.headers.host || allowed.includes(origin); } catch { ok = false; }
        if (!ok) {
          socket.write("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n");
          socket.destroy();
          return;
        }
      }

      // Authenticate BEFORE completing the WebSocket handshake.
      // Reject the upgrade with 401 so unauthenticated clients never get a
      // WebSocket connection (prevents information leakage via WS messages).
      this.checkSessionAuth(request).then((authenticated) => {
        if (!authenticated) {
          socket.write(
            "HTTP/1.1 401 Unauthorized\r\n" +
            "Content-Type: text/plain\r\n" +
            "Connection: close\r\n\r\n" +
            "Authentication required"
          );
          socket.destroy();
          return;
        }

        this.wss!.handleUpgrade(request, socket, head, (ws) => {
          this.wss!.emit("connection", ws, request);
        });
      }).catch(() => {
        socket.write("HTTP/1.1 500 Internal Server Error\r\n\r\n");
        socket.destroy();
      });
    });

    this.wss.on("connection", async (ws: WebSocketClient, req) => {
      // The upgrade handler already verified authentication; populate client metadata.
      ws.isAlive = true;
      ws.authenticated = false;

      try {
        await this.authenticateFromSession(ws, req);
      } catch (e: any) {
        wsLog.error(`WebSocket session auth error: ${e?.message ?? String(e)}`, { stack: e?.stack });
        ws.terminate();
        return;
      }

      ws.on("pong", () => {
        ws.isAlive = true;
      });

      ws.on("message", (data) => {
        // Per-client rate limit: max 100 messages per 10 seconds
        const now = Date.now();
        const timestamps = (this.clientMsgTimestamps.get(ws) ?? []).filter(t => now - t < 10_000);
        if (timestamps.length >= WebSocketManager.MAX_MSG_PER_10S) {
          // Answer through safeSend (backpressure cap) and give up on a client
          // that keeps flooding. The old raw ws.send here ran outside the
          // outbound cap that broadcasts respect, so an authenticated client
          // that flooded frames and never read its socket grew a server-side
          // backlog until the next tenant broadcast happened to trip the cap.
          ws.overLimitStrikes = (ws.overLimitStrikes ?? 0) + 1;
          if (ws.overLimitStrikes > WebSocketManager.MAX_OVER_LIMIT_STRIKES) {
            wsLog.warn(`Closing WS client: ${ws.overLimitStrikes} consecutive over-limit frames`);
            try { ws.close(1008, "Rate limit exceeded"); } catch { ws.terminate(); }
            return;
          }
          this.safeSend(ws, JSON.stringify({ type: "error", payload: { message: "Rate limit exceeded" } }));
          return;
        }
        ws.overLimitStrikes = 0;
        timestamps.push(now);
        this.clientMsgTimestamps.set(ws, timestamps);
        try {
          const message = JSON.parse(data.toString());
          this.handleMessage(ws, message);
        } catch (error) {
          wsLog.error(`WebSocket message parse error: ${(error as any)?.message ?? String((error as any))}`, { stack: (error as any)?.stack });
        }
      });

      ws.on("close", () => {
        this.removeClient(ws);
      });

      ws.on("error", (error) => {
        wsLog.error(`WebSocket error: ${(error as any)?.message ?? String((error as any))}`, { stack: (error as any)?.stack });
        this.removeClient(ws);
      });
    });
    
    this.startHeartbeat();
  }

  // Checks session auth and populates the ws client — called after upgrade is accepted.
  private async authenticateFromSession(ws: WebSocketClient, req: IncomingMessage): Promise<void> {
    if (!this.sessionStore || !req.headers.cookie) {
      return;
    }

    try {
      const cookies = cookie.parse(req.headers.cookie);
      const sessionCookie = cookies["connect.sid"];
      if (!sessionCookie) return;

      const sessionId = this.extractSessionId(sessionCookie);
      if (!sessionId) return;

      return new Promise((resolve) => {
        this.sessionStore!.get(sessionId, async (err: any, session: any) => {
          try {
            if (err || !session) { resolve(); return; }

            const sessionData = session as SessionData;
            // Every login path (native nativeUserId, passport SSO principal,
            // legacy session.user) resolves through sessionUserId, and the
            // user's active status and tenant are re-derived from the DB — the
            // session's copies are frozen at login. Then the SAME assurance
            // questions isAuthenticated asks on HTTP (AC-04): absolute native
            // lifetime / federated token validity, the tenant MFA gate, and the
            // tenant idle-timeout / IP-binding policy.
            let userId = sessionUserId(sessionData);
            let tenantId: string | undefined;
            if (userId) {
              const dbUser = await storage.getUser(userId);
              if (!dbUser) { try { ws.terminate(); } catch {} resolve(); return; }
              // Fail closed on a deactivated (suspended) account, as every HTTP
              // entrypoint does (auth.ts rejects isActive === false).
              if ((dbUser as any).isActive === false) { try { ws.terminate(); } catch {} resolve(); return; }
              tenantId = (dbUser as any).tenantId || DEFAULT_TENANT_ID; // NULL → default tenant, matching auth.ts
              const verdict = await evaluateStreamSessionAssurance({
                session: sessionData, dbUser, tenantId: tenantId!, ip: upgradeClientIp(req as any), path: "/ws",
              });
              if (verdict) {
                wsLog.info(`WebSocket session refused after upgrade: ${verdict.reason}`);
                try { ws.terminate(); } catch {}
                resolve(); return;
              }
              userId = (dbUser as any).id;
              ws.clientIp = upgradeClientIp(req as any);
              ws.assuranceDeadline = sessionAssuranceDeadline(sessionData);
            }

            if (userId) {
              ws.userId = userId;
              ws.sessionId = sessionId; // retained for periodic re-validation
              // Fall back to the default tenant, NOT the userId: broadcasts go to
              // broadcastToTenant(tenantId, …) and clients are bucketed only by
              // ws.tenantId, so a phantom self-id bucket (userId) is never reached
              // by any tenant broadcast — the user silently gets no realtime feed.
              // This matches the native path above and enforceTenantIsolation
              // (security.ts), which both resolve a missing tenant to DEFAULT_TENANT_ID.
              ws.tenantId = tenantId || DEFAULT_TENANT_ID;
              ws.authenticated = true;
              this.addClient(ws);

              ws.send(JSON.stringify({
                type: "authenticated",
                payload: { userId: ws.userId, tenantId: ws.tenantId },
                timestamp: new Date().toISOString()
              }));
            } else {
              // Not authenticated (session vanished between upgrade and this call, or
              // the native user row is gone) — terminate rather than leaving a stranded
              // OPEN socket that never joins this.clients, still answers pings so the
              // heartbeat never reaps it, and can never subscribe.
              try { ws.terminate(); } catch {}
            }
            resolve();
          } catch {
            try { ws.terminate(); } catch {}
            resolve();
          }
        });
      });
    } catch (error) {
      wsLog.error(`WebSocket session auth error: ${(error as any)?.message ?? String((error as any))}`, { stack: (error as any)?.stack });
    }
  }

  // Used by the upgrade handler to reject unauthenticated HTTP upgrades.
  private async checkSessionAuth(req: IncomingMessage): Promise<boolean> {
    if (!this.sessionStore || !req.headers.cookie) return false;
    try {
      const cookies = cookie.parse(req.headers.cookie);
      const sessionCookie = cookies["connect.sid"];
      if (!sessionCookie) return false;
      const sessionId = this.extractSessionId(sessionCookie);
      if (!sessionId) return false;
      return new Promise((resolve) => {
        this.sessionStore!.get(sessionId, (err: any, session: any) => {
          if (err || !session) { resolve(false); return; }
          const sessionData = session as SessionData;
          const userId = sessionUserId(sessionData);
          if (!userId) { resolve(false); return; }
          // A signed session naming a user is NOT enough (AC-04): the upgrade
          // must pass the same assurance gate as an HTTP request, or a
          // password-only session in an MFA-required tenant, an expired native
          // session or an expired SSO token would get the live tenant feed.
          // Any error answers false — the upgrade fails closed.
          storage.getUser(userId)
            .then((dbUser) => evaluateStreamSessionAssurance({
              session: sessionData, dbUser, tenantId: (dbUser as any)?.tenantId || DEFAULT_TENANT_ID,
              ip: upgradeClientIp(req as any), path: "/ws",
            }))
            .then((verdict) => {
              if (verdict) wsLog.info(`WebSocket upgrade refused: ${verdict.reason}`);
              resolve(!verdict);
            })
            .catch(() => resolve(false));
        });
      });
    } catch {
      return false;
    }
  }

  private extractSessionId(cookieValue: string): string | null {
    if (cookieValue.startsWith("s:")) {
      // Verify the HMAC signature against the session secret, exactly like the
      // HTTP path (express-session uses cookie-signature.unsign). Returning the
      // embedded id without checking the signature would trust a tampered cookie;
      // unsign() returns the raw id on a valid signature or false otherwise.
      if (this.sessionSecret) {
        const unsigned = cookieSignature.unsign(cookieValue.slice(2), this.sessionSecret);
        return unsigned === false ? null : unsigned;
      }
      // No secret configured (the HTTP session would also be non-functional):
      // fall back to the raw id so dev/test without SESSION_SECRET still works.
      const dotIndex = cookieValue.indexOf(".");
      if (dotIndex > 2) {
        return cookieValue.substring(2, dotIndex);
      }
      return null;
    }
    // Anything not in the signed `s:` form is REJECTED when a secret is set.
    // Previously this fell through to `return cookieValue`, so a raw, unsigned
    // session id was passed straight to sessionStore.get() — making /ws strictly
    // weaker than every HTTP route (express-session's unsign would reject it).
    // Session ids are not secrets in this system: they are surfaced by the tenant
    // session-admin endpoints and stored in the sessions/session_audit tables, so
    // anyone who reads one could have opened an authenticated socket for the
    // victim's live tenant feed without ever holding a valid signed cookie.
    if (this.sessionSecret) return null;
    return cookieValue;
  }

  // ~30s tick; re-validate the backing session every Nth tick (~5 min).
  private heartbeatTicks = 0;
  private static readonly REVALIDATE_EVERY_TICKS = 10;

  private startHeartbeat() {
    this.heartbeatInterval = setInterval(() => {
      this.heartbeatTicks++;
      const revalidate = this.heartbeatTicks % WebSocketManager.REVALIDATE_EVERY_TICKS === 0;
      this.wss?.clients.forEach((ws) => {
        const client = ws as WebSocketClient;
        if (client.isAlive === false) {
          this.removeClient(client);
          return client.terminate();
        }
        client.isAlive = false;
        client.ping();
        // A socket authenticates once at handshake and would otherwise keep
        // streaming its tenant's live feed for the socket's whole lifetime —
        // even after the user logs out or an admin revokes their sessions.
        // Periodically confirm the session still exists and still maps to the
        // same user; terminate otherwise. Bounds stale-privilege exposure to
        // one revalidation window instead of "until the client disconnects".
        // …and the session's own lifetime (native 12 h cap / SSO token expiry)
        // is honoured on the tick it lapses, not up to a sweep later (AC-04).
        // Revalidation re-reads the session, so an SSO token refreshed by an
        // ordinary request in the meantime extends the deadline instead.
        const lapsed = client.assuranceDeadline !== undefined && Date.now() > client.assuranceDeadline;
        if (revalidate || lapsed) this.revalidateSession(client);
      });
    }, 30000);

    wsLog.info("WebSocket server initialized on /ws");
  }

  /** Re-check a client's backing session; drop the socket if the session is
   *  gone or no longer authenticates the same user. No-op when the socket has
   *  no recoverable session id (e.g. dev without SESSION_SECRET). */
  private revalidateSession(client: WebSocketClient): void {
    if (!this.sessionStore || !client.authenticated || !client.sessionId) return;
    this.sessionStore.get(client.sessionId, async (err: any, session: any) => {
      // Transient store error (e.g. DB blip): don't kill the socket on a blip.
      if (err) return;
      if (!session) { this.dropClient(client, "Session ended"); return; }
      const data = session as SessionData;
      const userId = sessionUserId(data);
      if (!userId) { this.dropClient(client, "Session no longer authenticated"); return; }
      if (client.userId && userId !== client.userId) { this.dropClient(client, "Session user changed"); return; }
      // The socket's tenantId and authorization are fixed at connect. Re-derive the
      // user's CURRENT active-status and tenant from the DB every revalidation, so an
      // admin who SUSPENDS or RE-TENANTS a still-logged-in user (without revoking their
      // session) doesn't leave the socket streaming its ORIGINAL tenant's live security
      // feed until it happens to disconnect. Mirrors the connect-time isActive/tenant
      // derivation in authenticateFromSession. A transient DB error is not a drop signal.
      let dbUser: any;
      try {
        dbUser = await storage.getUser(client.userId!);
      } catch { return; /* transient DB blip — leave the socket for the next window */ }
      const reason = socketDropReasonForUserState(client, dbUser, DEFAULT_TENANT_ID);
      if (reason) { this.dropClient(client, reason); return; }
      // Re-ask the assurance questions on the CURRENT session (AC-04): the
      // native 12 h cap or the SSO token can lapse, the tenant can turn MFA on,
      // the session can go idle past the tenant's policy. An evaluation error
      // drops the socket (fail closed) — the client simply reconnects through
      // the upgrade gate.
      try {
        const verdict = await evaluateStreamSessionAssurance({
          session: data, dbUser, tenantId: dbUser?.tenantId || DEFAULT_TENANT_ID,
          ip: client.clientIp, path: "/ws",
        });
        if (verdict) { this.dropClient(client, `Session assurance lapsed: ${verdict.reason}`); return; }
        client.assuranceDeadline = sessionAssuranceDeadline(data);
      } catch {
        this.dropClient(client, "Session assurance could not be re-verified");
      }
    });
  }

  private dropClient(client: WebSocketClient, reason: string): void {
    try {
      if (client.readyState === WebSocket.OPEN) {
        client.send(JSON.stringify({ type: "session_revoked", payload: { message: reason }, timestamp: new Date().toISOString() }));
      }
    } catch { /* ignore send failure — we terminate regardless */ }
    this.removeClient(client);
    client.terminate();
  }

  private handleMessage(ws: WebSocketClient, message: any) {
    switch (message.type) {
      case "authenticate":
        ws.send(JSON.stringify({ 
          type: "auth_status", 
          payload: { 
            authenticated: ws.authenticated || false,
            message: ws.authenticated ? "Already authenticated via session" : "Session-based authentication required"
          },
          timestamp: new Date().toISOString() 
        }));
        break;
      case "subscribe":
        if (ws.authenticated && ws.tenantId) {
          if (typeof message.channel !== "string" || message.channel.length === 0 || message.channel.length > 128) {
            ws.send(JSON.stringify({ type: "error", payload: { message: "Invalid channel name" } }));
            break;
          }
          const tenantScopedChannel = `${ws.tenantId}:${message.channel}`;
          this.subscribeToChannel(ws, tenantScopedChannel);
        } else {
          ws.send(JSON.stringify({
            type: "error",
            payload: { message: "Authentication required for subscriptions" },
            timestamp: new Date().toISOString()
          }));
        }
        break;
      case "unsubscribe":
        if (ws.tenantId) {
          if (typeof message.channel !== "string" || message.channel.length === 0 || message.channel.length > 128) break;
          const tenantScopedChannel = `${ws.tenantId}:${message.channel}`;
          this.unsubscribeFromChannel(ws, tenantScopedChannel);
        }
        break;
      case "ping":
        ws.send(JSON.stringify({ type: "pong", timestamp: new Date().toISOString() }));
        break;
      default:
        wsLog.info("Unknown WebSocket message type:", message.type);
    }
  }

  private readonly MAX_CONNECTIONS_PER_TENANT = 50;
  // Per-user and global ceilings. Without a per-user cap, a single authenticated
  // member of a tenant could open MAX_CONNECTIONS_PER_TENANT sockets and (under the
  // old evict-oldest policy) knock every other member of their tenant off the
  // realtime feed. We now REJECT the offender's new socket instead of evicting
  // existing ones, so a flooder can only exhaust its OWN quota.
  private readonly MAX_CONNECTIONS_PER_USER = 10;
  private readonly MAX_CONNECTIONS_GLOBAL = 20000;

  private rejectConnection(ws: WebSocketClient, reason: string) {
    try {
      ws.send(JSON.stringify({ type: "error", payload: { message: reason }, timestamp: new Date().toISOString() }));
    } catch { /* best effort */ }
    // 1013 = "Try Again Later" (server overloaded / quota) per RFC 6455.
    try { ws.close(1013, reason.slice(0, 120)); } catch { ws.terminate(); }
  }

  private addClient(ws: WebSocketClient) {
    // authenticateFromSession does an async DB round-trip (getUser) before calling us on
    // the native-auth path. If the socket disconnects during that window its "close" fires
    // before this insert, so removeClient never runs for it — adding it now would strand a
    // closed socket in the tenant map (the heartbeat sweep only sees wss.clients). Skip it.
    if (ws.readyState !== WebSocket.OPEN) {
      this.removeClient(ws);
      return;
    }
    const tenantId = ws.tenantId || "";

    // Global ceiling: bound total sockets across all tenants (memory / fd guard).
    if ((this.wss?.clients?.size ?? 0) > this.MAX_CONNECTIONS_GLOBAL) {
      this.rejectConnection(ws, "Server realtime connection capacity reached; retry later");
      return;
    }

    if (!this.clients.has(tenantId)) {
      this.clients.set(tenantId, new Set());
    }

    const tenantClients = this.clients.get(tenantId)!;

    // Per-user cap: one member can't monopolize (or evict) the tenant's slots.
    if (ws.userId) {
      let userCount = 0;
      for (const c of tenantClients) if (c.userId === ws.userId) userCount++;
      if (userCount >= this.MAX_CONNECTIONS_PER_USER) {
        this.rejectConnection(ws, "Per-user realtime connection limit reached");
        return;
      }
    }

    // Per-tenant cap: reject the NEW connection rather than evicting an existing,
    // legitimate member — a flood harms only the flooder, not their tenant-mates.
    if (tenantClients.size >= this.MAX_CONNECTIONS_PER_TENANT) {
      this.rejectConnection(ws, "Tenant realtime connection limit reached");
      return;
    }

    tenantClients.add(ws);
  }

  private subscribeToChannel(ws: WebSocketClient, tenantScopedChannel: string) {
    const key = `channel:${tenantScopedChannel}`;
    if (!this.clients.has(key)) {
      this.clients.set(key, new Set());
    }
    const set = this.clients.get(key)!;

    // Only count (and limit) a genuinely new subscription. The channel Set
    // de-dupes membership, but the counter used to increment on every subscribe
    // frame while unsubscribe decrements at most once — so duplicate subscribes
    // (multiple components / effect re-runs on one socket) ratcheted the count
    // up until it hit MAX_SUBS_PER_CLIENT and locked the client out of all
    // subscriptions. Re-subscribing to a channel already joined just re-acks.
    if (!set.has(ws)) {
      const subs = this.clientSubCount.get(ws) ?? 0;
      if (subs >= WebSocketManager.MAX_SUBS_PER_CLIENT) {
        ws.send(JSON.stringify({ type: "error", payload: { message: "Subscription limit exceeded" } }));
        return;
      }
      set.add(ws);
      this.clientSubCount.set(ws, subs + 1);
    }

    ws.send(JSON.stringify({
      type: "subscribed",
      payload: { channel: tenantScopedChannel },
      timestamp: new Date().toISOString()
    }));
  }

  private unsubscribeFromChannel(ws: WebSocketClient, tenantScopedChannel: string) {
    const key = `channel:${tenantScopedChannel}`;
    const had = this.clients.get(key)?.has(ws) ?? false;
    this.clients.get(key)?.delete(ws);
    if (had) {
      const subs = this.clientSubCount.get(ws) ?? 0;
      if (subs > 0) this.clientSubCount.set(ws, subs - 1);
    }
    // Remove empty Set to prevent unbounded Map growth
    if (this.clients.get(key)?.size === 0) this.clients.delete(key);
  }

  private removeClient(ws: WebSocketClient) {
    this.clients.forEach((clientSet, key) => {
      clientSet.delete(ws);
      // Remove empty Set entries to prevent unbounded Map growth
      if (clientSet.size === 0) this.clients.delete(key);
    });
    this.clientMsgTimestamps.delete(ws);
    this.clientSubCount.delete(ws);
  }

  // ── Cross-worker fan-out ────────────────────────────────────────────────────
  //
  // `this.clients` is PROCESS-LOCAL and each worker runs its own WebSocketServer
  // (index.ts calls wsManager.initialize per worker), while production runs up to
  // CLUSTER_WORKERS_MAX workers — default 8 — with the kernel spreading both the
  // browser WebSocket connections AND the work that produces events across them.
  //
  // So a broadcast reached only the clients that happened to land on the SAME
  // worker as the producer:
  //
  //  - startRealtimePipeline() runs on EVERY worker, so an alert is broadcast by
  //    whichever worker ingested the batch. An analyst's socket lives on one
  //    worker, so they saw roughly 1/N of alerts — 12.5% on a default box.
  //  - The cluster-wide singleton engines (UEBA, breach likelihood, threat-intel
  //    matches, source health, causality) are gated to worker 1, so their events
  //    reached ONLY the analysts who happened to connect to worker 1. Everyone
  //    else never saw them at all.
  //  - Route-triggered broadcasts (hunt alerts, saved-search alerts) fire on the
  //    worker serving that HTTP request, which is usually not the analyst's.
  //
  // The socket stays connected and the UI keeps rendering, so nothing surfaces
  // the loss. Not reproducible in development: resolveWorkerCount() returns 1
  // unless NODE_ENV=production.
  //
  // Fixed the way this codebase already fixes this class — cluster.ts relays
  // LICENSE_CACHE_INVALIDATE and DECEPTION_ROUTES_INVALIDATE. The producing
  // worker delivers locally, then asks the primary to fan the same delivery out
  // to every other worker. Relayed deliveries are applied locally ONLY, so they
  // cannot re-relay and loop.
  private static readonly MAX_RELAY_BYTES = 256 * 1024;

  private relayBroadcast(msg: Record<string, unknown>): void {
    if (typeof process.send !== "function") return; // not a cluster worker
    try {
      const encoded = JSON.stringify(msg);
      if (encoded.length > WebSocketManager.MAX_RELAY_BYTES) {
        // Loud rather than silent: dropping the relay would recreate exactly the
        // bug this exists to fix, but only for large payloads, which is worse
        // than either extreme because it would look like it works.
        wsLog.error(
          `WS broadcast too large to relay across workers (${encoded.length}B > ${WebSocketManager.MAX_RELAY_BYTES}B) — ` +
          `clients on other workers will NOT receive this "${String(msg.msgType)}" event`,
        );
        return;
      }
      process.send({ type: "WS_BROADCAST", ...msg });
    } catch {
      /* primary gone / channel closed — local delivery already happened */
    }
  }

  /**
   * Apply a broadcast that arrived from another worker via the primary.
   * Local delivery only — never re-relays.
   */
  applyRelayedBroadcast(msg: any): void {
    switch (msg?.msgType) {
      case "tenant":
        this.deliverToTenant(msg.tenantId, msg.messageStr);
        break;
      case "channel":
        this.deliverToChannel(msg.tenantId, msg.channel, msg.messageStr);
        break;
      case "all":
        this.deliverToAll(msg.messageStr);
        break;
    }
  }

  private deliverToTenant(tenantId: string, messageStr: string): void {
    const tenantClients = this.clients.get(tenantId);
    if (tenantClients) {
      // Defense-in-depth tenant re-check (mirrors broadcastToChannel): Set
      // membership already implies the tenant, and ws.tenantId is immutable after
      // addClient, but re-verifying makes a future refactor that mis-buckets a
      // socket fail closed rather than leak cross-tenant.
      tenantClients.forEach((client) => {
        if (client.tenantId === tenantId) this.safeSend(client, messageStr);
      });
    }
  }

  broadcastToTenant(tenantId: string, type: string, payload: any) {
    const messageStr = JSON.stringify({
      type,
      payload,
      tenantId,
      timestamp: new Date().toISOString(),
    } as BroadcastMessage);
    this.deliverToTenant(tenantId, messageStr);
    this.relayBroadcast({ msgType: "tenant", tenantId, messageStr });
  }

  private deliverToChannel(tenantId: string, channel: string, messageStr: string): void {
    const key = `channel:${tenantId}:${channel}`;
    const channelClients = this.clients.get(key);
    if (channelClients) {
      channelClients.forEach((client) => {
        if (client.tenantId === tenantId) this.safeSend(client, messageStr);
      });
    }
  }

  broadcastToChannel(tenantId: string, channel: string, type: string, payload: any) {
    const messageStr = JSON.stringify({
      type,
      payload,
      tenantId,
      timestamp: new Date().toISOString(),
    } as BroadcastMessage);
    this.deliverToChannel(tenantId, channel, messageStr);
    this.relayBroadcast({ msgType: "channel", tenantId, channel, messageStr });
  }

  broadcastToAll(type: string, payload: any, isTenantAgnostic: boolean = false) {
    if (!isTenantAgnostic) {
      if (process.env.NODE_ENV === "production") {
        throw new Error("broadcastToAll requires isTenantAgnostic=true in production to prevent cross-tenant data leakage");
      }
      wsLog.warn("broadcastToAll called without isTenantAgnostic flag - ensure payload contains no tenant-specific data");
    }
    const messageStr = JSON.stringify({
      type,
      payload,
      timestamp: new Date().toISOString(),
    } as BroadcastMessage);
    this.deliverToAll(messageStr);
    this.relayBroadcast({ msgType: "all", messageStr });
  }

  private deliverToAll(messageStr: string): void {
    this.wss?.clients.forEach((client) => this.safeSend(client as WebSocketClient, messageStr));
  }

  notifyNewThreat(tenantId: string, threat: any) {
    this.broadcastToTenant(tenantId, "threat:new", threat);
    this.broadcastToChannel(tenantId, "threats", "threat:new", threat);
  }

  notifyOffenseCreated(tenantId: string, offense: any) {
    this.broadcastToTenant(tenantId, "offense:created", offense);
    this.broadcastToChannel(tenantId, "offenses", "offense:created", offense);
  }

  notifyOffenseUpdated(tenantId: string, offense: any) {
    this.broadcastToTenant(tenantId, "offense:updated", offense);
    this.broadcastToChannel(tenantId, "offenses", "offense:updated", offense);
  }

  notifyAlertGenerated(tenantId: string, alert: any) {
    this.broadcastToTenant(tenantId, "alert:new", alert);
    this.broadcastToChannel(tenantId, "alerts", "alert:new", alert);
  }

  notifyPlaybookExecuted(tenantId: string, execution: any) {
    this.broadcastToTenant(tenantId, "playbook:executed", execution);
    this.broadcastToChannel(tenantId, "playbooks", "playbook:executed", execution);
  }

  notifySystemMetricsUpdated(tenantId: string, metrics: any) {
    this.broadcastToTenant(tenantId, "metrics:updated", metrics);
  }

  notifyDarkWebAlert(tenantId: string, alert: any) {
    this.broadcastToTenant(tenantId, "darkweb:alert", alert);
  }

  notifyUebaAnomaly(tenantId: string, anomaly: any) {
    this.broadcastToTenant(tenantId, "ueba:anomaly", anomaly);
  }

  // ── Case events ─────────────────────────────────────────────────────────
  // Emitted by caseRoutes/soarEngine after each successful case write so the
  // queue and detail pages update live instead of on their next poll. Payloads
  // stay small — clients react by invalidating their queries, not by patching
  // caches from the wire.

  notifyCaseCreated(tenantId: string, kase: any) {
    this.broadcastToTenant(tenantId, "case:created", kase);
    this.broadcastToChannel(tenantId, "cases", "case:created", kase);
  }

  notifyCaseUpdated(tenantId: string, kase: any) {
    this.broadcastToTenant(tenantId, "case:updated", kase);
    this.broadcastToChannel(tenantId, "cases", "case:updated", kase);
  }

  notifyCaseSlaBreached(tenantId: string, kase: any) {
    this.broadcastToTenant(tenantId, "case:sla-breached", kase);
    this.broadcastToChannel(tenantId, "cases", "case:sla-breached", kase);
  }

  /** A case climbed into a higher triage band on its own — see server/caseTriage.ts. */
  notifyCaseEscalated(tenantId: string, kase: any) {
    this.broadcastToTenant(tenantId, "case:escalated", kase);
    this.broadcastToChannel(tenantId, "cases", "case:escalated", kase);
  }

  getConnectionCount(): number {
    return this.wss?.clients.size || 0;
  }

  getTenantConnectionCount(tenantId: string): number {
    return this.clients.get(tenantId)?.size || 0;
  }

  shutdown() {
    if (this.heartbeatInterval) {
      clearInterval(this.heartbeatInterval);
    }
    this.wss?.close();
  }
}

/**
 * Decide whether a live authenticated socket must be dropped given the user's CURRENT
 * db state, compared to the (userId, tenantId) fixed on the socket at connect time.
 * Pure + exported so the tenant/active-status re-validation policy is unit-testable
 * without a live WebSocket or DB. Returns a drop reason, or null to keep the socket.
 *   - user row gone          → drop (deleted)
 *   - isActive === false     → drop (suspended; a suspended user must not keep the feed)
 *   - current tenant changed  → drop (re-tenanted; else it streams the OLD tenant's feed)
 * A NULL db tenant resolves to defaultTenantId, matching authenticateFromSession.
 */
export function socketDropReasonForUserState(
  client: { userId?: string; tenantId?: string },
  dbUser: { id?: string; isActive?: boolean | null; tenantId?: string | null } | null | undefined,
  defaultTenantId: string,
): string | null {
  if (!dbUser) return "User no longer exists";
  if (dbUser.isActive === false) return "User deactivated";
  const currentTenant = dbUser.tenantId || defaultTenantId;
  if (client.tenantId && currentTenant !== client.tenantId) return "User re-tenanted";
  return null;
}

export const wsManager = new WebSocketManager();

// Worker side of the cross-worker fan-out. The primary (cluster.ts) relays a
// WS_BROADCAST from the producing worker to every OTHER worker; each applies it
// to its own local client set. Applied locally only — never re-relayed, so this
// cannot loop.
if (typeof process !== "undefined" && process.on) {
  process.on("message", (msg: any) => {
    if (msg?.type === "WS_BROADCAST") wsManager.applyRelayedBroadcast(msg);
  });
}
