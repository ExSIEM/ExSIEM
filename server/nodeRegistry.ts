import type { Express } from "express";
import { db } from "./db";
import { sql } from "drizzle-orm";
import { securityLogs } from "@shared/schema";
import { isAuthenticated } from "./auth";
import { requireSuperAdmin } from "./rbac";
import { requirePlatformSession } from "./middleware/interactiveSession";
import { apiLimiter, auditLog, SecurityEvents } from "./security";
import { enforceClusterTransport } from "./lib/clusterTls";
import { collectLocalNodeStats, getLocalRecentAlerts } from "./fleetMonitor";
import { createChildLogger } from "./logger";
import { asyncHandler } from "./lib/asyncHandler";
import { randomUUID, timingSafeEqual } from "crypto";

const log = createChildLogger("node-registry");

// ── Table creation ────────────────────────────────────────────────────────────

async function ensureClusterNodesTable(): Promise<void> {
  try {
    await db.execute(sql.raw(`
      CREATE TABLE IF NOT EXISTS cluster_nodes (
        id TEXT PRIMARY KEY DEFAULT gen_random_uuid()::text,
        node_name TEXT NOT NULL,
        node_type TEXT NOT NULL,
        ip_address TEXT NOT NULL,
        port INTEGER NOT NULL DEFAULT 5000,
        status TEXT NOT NULL DEFAULT 'online',
        eps_current INTEGER NOT NULL DEFAULT 0,
        eps_peak INTEGER NOT NULL DEFAULT 0,
        logs_forwarded_total BIGINT NOT NULL DEFAULT 0,
        version TEXT,
        tenant_id VARCHAR,
        node_secret TEXT,
        last_heartbeat TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        registered_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        metadata JSONB DEFAULT '{}'::jsonb
      )
    `));
    // Idempotent migrations for older installs that pre-date tenant_id / node_secret.
    await db.execute(sql.raw(`ALTER TABLE cluster_nodes ADD COLUMN IF NOT EXISTS tenant_id VARCHAR`));
    await db.execute(sql.raw(`ALTER TABLE cluster_nodes ADD COLUMN IF NOT EXISTS node_secret TEXT`));
    // The register endpoint uses ON CONFLICT (node_name, ip_address) — requires
    // a matching unique constraint or unique index. Without this every cluster
    // node registration after the first hit 'no unique or exclusion constraint
    // matching the ON CONFLICT specification' and failed with HTTP 500.
    await db.execute(sql.raw(
      `CREATE UNIQUE INDEX IF NOT EXISTS uq_cluster_nodes_name_ip ON cluster_nodes (node_name, ip_address)`
    ));
  } catch {
    // Table already exists (created by drizzle-kit push) — no action needed
  }
}

// EX-001/EX-002: tenant-scoped, single-use enrollment tokens. The register
// endpoint is gated only by the shared CLUSTER_KEY and used to accept a
// caller-controlled tenantId — so any CLUSTER_KEY holder could bind a node to an
// arbitrary victim tenant (EX-002), and a default install that sent no tenantId
// produced a NULL-tenant node that the forward path 403s forever, dropping
// telemetry (EX-001). An enrollment token is issued by a superadmin FOR a
// specific tenant, is single-use and expiring, and is the ONLY way to establish
// a node's tenant binding: the manager derives tenant_id from the token row, not
// from request data.
async function ensureEnrollmentTokensTable(): Promise<void> {
  try {
    await db.execute(sql.raw(`
      CREATE TABLE IF NOT EXISTS cluster_enrollment_tokens (
        token TEXT PRIMARY KEY,
        tenant_id VARCHAR NOT NULL,
        node_type TEXT,
        created_by TEXT,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        expires_at TIMESTAMPTZ NOT NULL,
        used_at TIMESTAMPTZ,
        used_by_node TEXT
      )
    `));
  } catch {
    // Table already exists — no action needed.
  }
}

// Validate + atomically consume an enrollment token. Returns the bound tenantId
// on success, or null if the token is missing/unknown/expired/already-used. The
// UPDATE ... WHERE used_at IS NULL AND expires_at > NOW() is the single-use race
// guard: two concurrent registers with the same token — only one row updates.
// Validate + atomically consume an enrollment token. Returns the bound tenantId
// on success, or null if the token is missing/unknown/expired/already-used. The
// UPDATE ... WHERE used_at IS NULL AND expires_at > NOW() is the single-use race
// guard: two concurrent registers with the same token — only one row updates.
//
// STRICTLY single-use, deliberately. The multi-worker/restart problem this token
// was blamed for (EX25-001) is NOT solved by relaxing it: any relaxation keyed on
// caller-supplied identity (host name, IP) hands a stolen token to whoever can
// spoof that identity, which is precisely what single-use exists to prevent. It is
// solved on the NODE side instead — all workers of a host share ONE durable node
// identity (see ingestForwarder's node-state file), so one host consumes exactly
// one token exactly once, and a restart reloads the credential rather than
// re-enrolling.
async function consumeEnrollmentToken(token: string, nodeName: string): Promise<string | null> {
  if (!token || token.trim().length === 0) return null;
  try {
    const r = await db.execute(sql`
      UPDATE cluster_enrollment_tokens
      SET used_at = NOW(), used_by_node = ${nodeName}
      WHERE token = ${token.trim()} AND used_at IS NULL AND expires_at > NOW()
      RETURNING tenant_id
    `);
    const row = (r.rows as Array<{ tenant_id: string }>)[0];
    return row?.tenant_id ?? null;
  } catch (e: any) {
    log.error(`Enrollment token consume failed: ${e?.message ?? String(e)}`);
    return null;
  }
}

// ── Auth helper ───────────────────────────────────────────────────────────────

function checkClusterKey(req: any, res: any): boolean {
  const provided = req.headers["x-cluster-key"] as string | undefined;
  const expected = process.env.CLUSTER_KEY;
  if (!expected || !provided) {
    res.status(401).json({ error: "Invalid cluster key" });
    return false;
  }
  const a = Buffer.from(provided);
  const b = Buffer.from(expected);
  const valid = a.length === b.length && timingSafeEqual(a, b);
  if (!valid) {
    res.status(401).json({ error: "Invalid cluster key" });
    return false;
  }
  return true;
}

// ── Routes ────────────────────────────────────────────────────────────────────

export function registerNodeRegistryRoutes(app: Express): void {
  // POST /api/cluster/nodes/register
  app.post("/api/cluster/nodes/register", apiLimiter, enforceClusterTransport, asyncHandler(async (req: any, res) => {
    try {
      if (!checkClusterKey(req, res)) return;

      const { nodeName, nodeType, ipAddress, port, version, tenantId } = req.body as {
        nodeName: string;
        nodeType: string;
        ipAddress: string;
        port?: number;
        version?: string;
        tenantId?: string;
      };

      if (!nodeName || !nodeType || !ipAddress) {
        return res.status(400).json({ error: "nodeName, nodeType, and ipAddress are required" });
      }

      // EX-001/EX-002: tenant identity must be AUTHORITY-ISSUED, not caller-
      // asserted. The tenant a node binds to comes from a superadmin-issued,
      // single-use enrollment token (x-enrollment-token) — never from the request
      // body. This simultaneously (a) stops a CLUSTER_KEY holder from binding a
      // node to an arbitrary victim tenant [EX-002] and (b) gives the default
      // installer a real binding instead of the NULL-tenant → 403 → drop chain
      // [EX-001]. `EXSIEM_ALLOW_LEGACY_CLUSTER_ENROLLMENT=true` restores the old
      // caller-tenantId behaviour for a controlled migration window only.
      const enrollmentToken = (req.headers["x-enrollment-token"] as string | undefined)?.trim();
      const legacyEnrollment = process.env.EXSIEM_ALLOW_LEGACY_CLUSTER_ENROLLMENT === "true";
      let effectiveTenantIdForRegister: string | null = null;

      if (enrollmentToken) {
        const boundTenant = await consumeEnrollmentToken(enrollmentToken, nodeName);
        if (!boundTenant) {
          log.warn(`Register rejected: invalid/expired/used enrollment token for ${nodeName} @ ${ipAddress}`);
          return res.status(403).json({ error: "Invalid, expired, or already-used enrollment token" });
        }
        effectiveTenantIdForRegister = boundTenant;
      } else if (tenantId && tenantId.trim().length > 0) {
        // A caller tried to assert a tenant WITHOUT a token. Reject unless the
        // operator has explicitly opted into the legacy migration mode.
        if (!legacyEnrollment) {
          log.warn(`Register rejected: caller asserted tenantId=${tenantId} without an enrollment token (${nodeName} @ ${ipAddress})`);
          return res.status(403).json({
            error: "An enrollment token is required to bind a node to a tenant. Ask a superadmin to issue one via POST /api/cluster/enrollment-tokens.",
          });
        }
        effectiveTenantIdForRegister = tenantId.trim(); // legacy opt-in only
      }
      // else: no token and no tenantId → an unbound (NULL-tenant) node. It will
      // register but the forward path 403s until it is bound (register again with
      // a token), preserving the fail-closed posture.

      // Issue a per-node secret. The node uses this for subsequent
      // heartbeat / forward calls so the shared CLUSTER_KEY alone can't be
      // replayed by a different node, and each forward request can be tied
      // to a specific registered node (and therefore a specific tenantId).
      const nodeSecret = randomUUID().replace(/-/g, '') + randomUUID().replace(/-/g, '');

      // Read the presented secret. PR #63 disabled secret rotation on
      // re-registration (legitimate owners shouldn't be locked out of
      // their in-flight heartbeats). This presented secret is now used
      // for a SECOND purpose: deciding whether to RETURN the existing
      // secret in the response. Without this, anyone with the shared
      // CLUSTER_KEY could call register against an existing (name, ip)
      // pair and receive that node's secret — i.e. CLUSTER_KEY alone
      // would let an attacker hijack any registered node.
      const _ps = (req.headers['x-node-secret'] as string | undefined)?.trim();
      const presentedSecret: string | null = _ps && _ps.length > 0 ? _ps : null;

      // Upsert by (node_name, ip_address). The presented secret (if any) is
      // used to decide whether we recognize the caller as the existing
      // node's legitimate owner:
      //   - If they present the *current* secret, this is a legitimate
      //     re-registration (e.g. ingest node restarted). Keep the existing
      //     secret so in-flight heartbeats still authenticate. Rotating
      //     here would lock the running node out for the duration of the
      //     re-registration cycle.
      //   - If they don't present a secret (or present a wrong one),
      //     also keep the existing secret. We can't tell whether this is
      //     a stranger trying to take over the slot or the legitimate
      //     owner who lost their state, so reject the secret change.
      //     They'll need manual cleanup if they really lost the secret.
      //   - New nodes (no conflict) get a freshly-generated secret.
      // Net effect: secret never rotates via the register endpoint. New
      // rows get a new secret, existing rows keep theirs.
      // (Reserved for future: x-node-secret could be used to gate
      // re-registration if we ever want to reject mismatched callers
      // outright instead of silently keeping the existing secret. For
      // now we accept all callers and never rotate the secret here.)
      const result = await db.execute(sql`
        INSERT INTO cluster_nodes (id, node_name, node_type, ip_address, port, version, status, last_heartbeat, tenant_id, node_secret)
        VALUES (
          gen_random_uuid()::text,
          ${nodeName},
          ${nodeType},
          ${ipAddress},
          ${port ?? 5000},
          ${version ?? null},
          'online',
          NOW(),
          ${effectiveTenantIdForRegister},
          ${nodeSecret}
        )
        ON CONFLICT (node_name, ip_address)
        DO UPDATE SET
          -- Liveness (status/last_heartbeat) and advertised metadata
          -- (port/version) are deliberately NOT refreshed here. The register
          -- endpoint is gated only by the shared CLUSTER_KEY, so refreshing them
          -- unconditionally let any CLUSTER_KEY holder pin a crashed node
          -- 'online' (bypassing the 90s reap in the health monitor) or rewrite
          -- another node's port/version — the exact hole /heartbeat was hardened
          -- against. They are refreshed below, only after the presented per-node
          -- secret proves ownership (callerIsLegitimateOwner).
          -- node_secret intentionally NOT updated here either (never rotate via
          -- this endpoint, so in-flight heartbeats stay authenticated).
          tenant_id = COALESCE(cluster_nodes.tenant_id, EXCLUDED.tenant_id)
        RETURNING id, node_secret, tenant_id
      `);

      const rows = result.rows as Array<{ id: string; node_secret: string; tenant_id?: string | null }>;
      const row = rows[0];
      // The upsert keeps an existing binding (COALESCE), so a node already bound
      // to ANOTHER tenant silently stayed there while the single-use token was
      // burned. Say so.
      if (effectiveTenantIdForRegister && row?.tenant_id && row.tenant_id !== effectiveTenantIdForRegister) {
        log.warn(`Register refused: node ${nodeName} @ ${ipAddress} is already bound to tenant ${row.tenant_id}, token was for ${effectiveTenantIdForRegister}`);
        return res.status(409).json({ error: "This node is already bound to a different tenant; revoke it before re-enrolling" });
      }

      // Was this a brand-new node (no conflict, so the row's secret is
      // the one we just generated) or an existing row whose secret we
      // kept? Compare the returned secret to the one we minted.
      const isFreshlyInserted = row?.node_secret === nodeSecret;
      // Return the secret only when the caller is provably authorized:
      //   - new insert: nobody could have had this secret before, safe
      //     to disclose so the node can start authenticating heartbeats
      //   - existing row + matching presented secret: caller already
      //     knows it (proves they own the slot), safe to re-confirm
      // Otherwise: the row's secret stays server-side. The caller
      // already lost it OR is impersonating a different node.
      // Constant-time compare: presentedSecret is attacker-controlled and is
      // being matched against the stored node secret, so a plain === leaks a
      // timing side-channel on that secret (every other node-secret check in
      // this file already uses timingSafeEqual).
      const secretsMatch = (a: string, b: string): boolean => {
        const ab = Buffer.from(a), bb = Buffer.from(b);
        return ab.length === bb.length && timingSafeEqual(ab, bb);
      };
      const callerIsLegitimateOwner = !isFreshlyInserted &&
        presentedSecret !== null &&
        !!row?.node_secret &&
        secretsMatch(row.node_secret, presentedSecret);
      const reveal = isFreshlyInserted || callerIsLegitimateOwner;

      // Refresh liveness/metadata ONLY for a proven owner. Fresh inserts are
      // already 'online' via the INSERT VALUES above. A CLUSTER_KEY-only caller
      // (no/invalid secret) leaves the existing row's status/last_heartbeat
      // untouched, so a crashed node stays reap-eligible instead of being
      // spoofed back 'online' — fail-closed, matching /heartbeat.
      if (callerIsLegitimateOwner && row?.id) {
        await db.execute(sql`
          UPDATE cluster_nodes
          SET status = 'online',
              last_heartbeat = NOW(),
              port = ${port ?? 5000},
              version = ${version ?? null}
          WHERE id = ${row.id}
        `);
      }

      if (!reveal) {
        log.warn(`Re-register without valid secret: ${nodeName} @ ${ipAddress} — not disclosing secret to caller`);
      } else {
        log.info(`Node registered: ${nodeName} (${nodeType}) @ ${ipAddress} tenant=${tenantId ?? 'none'}${isFreshlyInserted ? ' [new]' : ' [confirmed]'}`);
      }
      return res.json({
        id: row?.id,
        ...(reveal ? { nodeSecret: row?.node_secret } : {}),
      });
    } catch (error: any) {
      // Include the underlying pg error code/detail when present — drizzle
      // wraps the SQL and message in its own Error but the original cause
      // carries the PG-specific code (e.g. 23505 unique violation).
      const cause: any = (error as any)?.cause;
      const detail = cause ? ` | pg=${cause.code ?? ''} ${cause.detail ?? cause.message ?? ''}` : '';
      log.error(`Error registering node: ${error?.message ?? String(error)}${detail}`, { stack: error?.stack });
      return res.status(500).json({ error: "Internal server error" });
    }
  }));

  // POST /api/cluster/nodes/heartbeat
  // Requires the same x-node-id + x-node-secret combination as /logs/forward,
  // so a node can only update its own metrics. Previously any node holding
  // the shared CLUSTER_KEY could pump fake EPS / heartbeat values for any
  // other node by setting the nodeId field in the body.
  app.post("/api/cluster/nodes/heartbeat", apiLimiter, enforceClusterTransport, asyncHandler(async (req: any, res) => {
    try {
      if (!checkClusterKey(req, res)) return;

      const headerNodeId = (req.headers['x-node-id'] as string | undefined)?.trim();
      const headerSecret = (req.headers['x-node-secret'] as string | undefined)?.trim();
      const { epsCurrent, epsForwardedTotal } = req.body as {
        epsCurrent?: number;
        epsForwardedTotal?: number;
      };
      // Require the per-node secret — CLUSTER_KEY alone must not let a caller
      // write to an arbitrary node row. (A previous legacy fallback accepted
      // body.nodeId with no secret, letting any key holder overwrite any node's
      // status/EPS by id.) Mirror /logs/forward which already mandates this.
      if (!headerNodeId || !headerSecret) {
        return res.status(401).json({ error: "x-node-id and x-node-secret headers are required" });
      }
      const r = await db.execute(sql`SELECT node_secret FROM cluster_nodes WHERE id = ${headerNodeId} LIMIT 1`);
      const node = (r.rows as any[])[0];
      if (!node || !node.node_secret) {
        return res.status(401).json({ error: "Unknown node" });
      }
      const a = Buffer.from(headerSecret);
      const b = Buffer.from(node.node_secret);
      if (a.length !== b.length || !timingSafeEqual(a, b)) {
        return res.status(401).json({ error: "Invalid node secret" });
      }

      await db.execute(sql`
        UPDATE cluster_nodes
        SET
          last_heartbeat = NOW(),
          eps_current = ${epsCurrent ?? 0},
          logs_forwarded_total = ${epsForwardedTotal ?? 0},
          status = 'online'
        WHERE id = ${headerNodeId}
      `);

      return res.json({ ok: true });
    } catch (error: any) {
      log.error(`Error processing heartbeat: ${error?.message ?? String(error)}`, { stack: error?.stack });
      return res.status(500).json({ error: "Internal server error" });
    }
  }));

  // GET /api/cluster/node-stats — the fleet poller's stats source.
  // Serves collectLocalNodeStats() (fleetMonitor.ts): node-wide EPS, gate
  // accepted count, 24h alert counts and the log table's on-disk size. The
  // poller used to target /api/system/gate-stats (session-authenticated → 401
  // for a cluster-key caller) and /api/stats/summary (nonexistent → 404), so
  // every fleet node card sat at zero. Auth: shared CLUSTER_KEY over the
  // cluster transport — the same trust level as heartbeat/forward, and this is
  // aggregate telemetry, not per-tenant row data.
  // Both key-only readers below are served by INGEST nodes to the manager that
  // polls them. On the manager itself they answered the same shared key — held
  // by every collector, including tenant-bound customer-site ones — with
  // platform-wide counts and every tenant's recent alert titles. A manager
  // reads its own stats in-process (fleetMonitor: isManager → local call), so
  // it never needs to serve them over the wire.
  const servedOnIngestNodesOnly = (req: any, res: any): boolean => {
    const mode = process.env.EXSIEM_MODE || "standalone";
    if (mode === "ingest") return true;
    log.warn(`Refusing key-only cluster read on a ${mode} node: ${req.method} ${req.path} from ${req.ip}`);
    res.status(403).json({ error: "This endpoint is served by ingest nodes only" });
    return false;
  };

  app.get("/api/cluster/node-stats", apiLimiter, enforceClusterTransport, asyncHandler(async (req: any, res) => {
    try {
      if (!checkClusterKey(req, res)) return;
      if (!servedOnIngestNodesOnly(req, res)) return;
      return res.json(await collectLocalNodeStats());
    } catch (error: any) {
      log.error(`Error collecting node stats: ${error?.message ?? String(error)}`, { stack: error?.stack });
      return res.status(500).json({ error: "Internal server error" });
    }
  }));

  // GET /api/cluster/alerts?severity=critical,high&limit=20 — recent local
  // alerts for the fleet Unified Alert Feed fan-out (/api/fleet/alerts). That
  // fan-out used to call each node's /api/alerts, which is session/API-key
  // authenticated and 401'd every cluster-key request — so the feed showed
  // permanent partial coverage with zero alerts. Same CLUSTER_KEY trust as
  // node-stats above; severities and limit are validated/clamped in
  // getLocalRecentAlerts.
  app.get("/api/cluster/alerts", apiLimiter, enforceClusterTransport, asyncHandler(async (req: any, res) => {
    try {
      if (!checkClusterKey(req, res)) return;
      if (!servedOnIngestNodesOnly(req, res)) return;
      const severities = String(req.query?.severity ?? "critical,high")
        .split(",").map((s: string) => s.trim()).filter(Boolean);
      const limit = parseInt(String(req.query?.limit ?? "20"), 10);
      return res.json(await getLocalRecentAlerts(severities, limit));
    } catch (error: any) {
      log.error(`Error listing cluster alerts: ${error?.message ?? String(error)}`, { stack: error?.stack });
      return res.status(500).json({ error: "Internal server error" });
    }
  }));

  // POST /api/cluster/enrollment-tokens — superadmin mints a single-use,
  // expiring, tenant-scoped enrollment token (EX-001/EX-002). The token is the
  // ONLY way to bind a new cluster node to a tenant. Body: { tenantId?, nodeType?,
  // ttlMinutes? }. tenantId defaults to the caller's own tenant.
  app.post("/api/cluster/enrollment-tokens", isAuthenticated, requirePlatformSession, asyncHandler(async (req: any, res) => {
    try {
      const userRole = req.user?.role /* server-stamped DB role only; never the IdP claim */;
      if (userRole !== "superadmin") {
        return res.status(403).json({ error: "Superadmin access required" });
      }
      const { tenantId, nodeType, ttlMinutes } = req.body ?? {};
      const boundTenant = (typeof tenantId === "string" && tenantId.trim().length > 0)
        ? tenantId.trim()
        : (req.user?.tenantId as string | undefined);
      if (!boundTenant) {
        return res.status(400).json({ error: "tenantId is required (no tenant on caller)" });
      }
      // Clamp TTL to [1 minute, 7 days]; default 60 minutes.
      const ttl = Math.min(Math.max(parseInt(String(ttlMinutes ?? 60), 10) || 60, 1), 7 * 24 * 60);
      const token = randomUUID().replace(/-/g, "") + randomUUID().replace(/-/g, "");
      await db.execute(sql`
        INSERT INTO cluster_enrollment_tokens (token, tenant_id, node_type, created_by, expires_at)
        VALUES (${token}, ${boundTenant}, ${nodeType ?? null}, ${req.user?.id ?? null}, NOW() + (${ttl} * INTERVAL '1 minute'))
      `);
      auditLog(SecurityEvents.CONFIG_CHANGED, {
        action: "cluster_enrollment_token_issued", tenantId: boundTenant, nodeType: nodeType ?? null, ttlMinutes: ttl,
      }, req);
      log.info(`Enrollment token issued for tenant=${boundTenant} (ttl=${ttl}m) by ${req.user?.id ?? "?"}`);
      return res.json({ token, tenantId: boundTenant, expiresInMinutes: ttl });
    } catch (error: any) {
      log.error(`Error issuing enrollment token: ${error?.message ?? String(error)}`, { stack: error?.stack });
      return res.status(500).json({ error: "Internal server error" });
    }
  }));

  // GET /api/cluster/nodes
  app.get("/api/cluster/nodes", isAuthenticated, asyncHandler(async (req: any, res) => {
    try {
      const userRole = req.user?.role /* server-stamped DB role only; never the IdP claim */;
      if (userRole !== "superadmin") {
        return res.status(403).json({ error: "Superadmin access required" });
      }
      const result = await db.execute(sql`
        SELECT
          id,
          node_name,
          node_type,
          ip_address,
          port,
          status,
          eps_current,
          eps_peak,
          logs_forwarded_total,
          version,
          last_heartbeat,
          registered_at,
          metadata,
          EXTRACT(EPOCH FROM (NOW() - last_heartbeat))::int AS seconds_since_heartbeat
        FROM cluster_nodes
        ORDER BY registered_at DESC
      `);

      return res.json(result.rows.map((r: any) => ({
        id: r.id,
        nodeName: r.node_name,
        nodeType: r.node_type,
        ipAddress: r.ip_address,
        port: r.port,
        status: r.status,
        epsCurrent: Number(r.eps_current ?? 0),
        epsPeak: Number(r.eps_peak ?? 0),
        logsForwardedTotal: Number(r.logs_forwarded_total ?? 0),
        version: r.version,
        lastHeartbeat: r.last_heartbeat,
        registeredAt: r.registered_at,
        metadata: r.metadata,
        secondsSinceHeartbeat: r.seconds_since_heartbeat,
      })));
    } catch (error: any) {
      log.error(`Error fetching nodes: ${error?.message ?? String(error)}`, { stack: error?.stack });
      return res.status(500).json({ error: "Internal server error" });
    }
  }));

  // DELETE /api/cluster/nodes/:id
  app.delete("/api/cluster/nodes/:id", isAuthenticated, requirePlatformSession, asyncHandler(async (req: any, res) => {
    try {
      const userRole = req.user?.role /* server-stamped DB role only; never the IdP claim */;
      if (userRole !== "superadmin") {
        return res.status(403).json({ error: "Superadmin access required" });
      }
      const { id } = req.params as { id: string };

      // REVOKE, not "mark offline". Setting status='offline' alone was undone by
      // the node's next heartbeat (30 s later, status back to 'online'), and
      // /logs/forward never read status at all — so a collector a superadmin
      // had removed in the Fleet UI as decommissioned or compromised kept
      // forwarding into its tenant indefinitely. Nulling the per-node secret
      // is what heartbeat / forward / re-register all key on ("Unknown node");
      // a genuinely returning node re-enrols with a fresh enrollment token.
      await db.execute(sql`
        UPDATE cluster_nodes SET status = 'revoked', node_secret = NULL WHERE id = ${id}
      `);
      log.warn(`Cluster node ${id} revoked by ${req.user?.id ?? "superadmin"}: secret cleared, further heartbeats/forwards will be refused`);

      return res.json({ ok: true, revoked: true });
    } catch (error: any) {
      log.error(`Error deleting node: ${error?.message ?? String(error)}`, { stack: error?.stack });
      return res.status(500).json({ error: "Internal server error" });
    }
  }));

  // GET /api/cluster/status — accepts /api/system/cluster-status alias too.
  // Can't use the routes.ts URL rewriter because nodeRegistry is registered
  // BEFORE registerRoutes (so unauth heartbeat endpoints aren't shadowed),
  // which means the rewriter sits AFTER us in the Express stack and never
  // catches requests destined for our handlers.
  //
  // Superadmin, like the per-node registry below it: the deployment mode, the
  // node totals, the fleet's EPS and MANAGER_IP are facts about the PLATFORM,
  // not about any tenant, and the cluster_nodes rollup here is not tenant-
  // filtered. In an MSSP deployment a customer's admin was reading the shared
  // SIEM's manager address and fleet size. requireSuperAdmin decides on the
  // effective role, so an API key gets exactly the ceiling it was issued
  // under (server/auth.ts): a key minted by a tenant admin, or by anyone from
  // a switched MSSP view, is analyst-or-admin and is refused here; only a key
  // that authenticates as superadmin reads platform status.
  app.get(["/api/cluster/status", "/api/system/cluster-status"], isAuthenticated, requireSuperAdmin, asyncHandler(async (_req: any, res) => {
    try {
      const result = await db.execute(sql`
        SELECT
          COUNT(*)::int AS node_count,
          COUNT(*) FILTER (WHERE status = 'online')::int AS online_count,
          COALESCE(SUM(eps_current), 0)::int AS total_eps
        FROM cluster_nodes
      `);

      const row = (result.rows as Array<{ node_count: number; online_count: number; total_eps: number }>)[0];

      return res.json({
        mode: process.env.EXSIEM_MODE || "standalone",
        nodeCount: row?.node_count ?? 0,
        onlineCount: row?.online_count ?? 0,
        totalEps: row?.total_eps ?? 0,
        managerIp: process.env.MANAGER_IP,
      });
    } catch (error: any) {
      log.error(`Error fetching cluster status: ${error?.message ?? String(error)}`, { stack: error?.stack });
      return res.status(500).json({ error: "Internal server error" });
    }
  }));

  // POST /api/cluster/logs/forward
  // Authenticated via shared CLUSTER_KEY (network/cluster-level) PLUS a
  // per-node x-node-id + x-node-secret (proves which registered node is
  // forwarding). The forwarded logs are written with the *registered* node's
  // tenantId — the body's tenantId is ignored to prevent any node holding
  // the shared CLUSTER_KEY from writing to another tenant.
  app.post("/api/cluster/logs/forward", apiLimiter, enforceClusterTransport, asyncHandler(async (req: any, res) => {
    try {
      if (!checkClusterKey(req, res)) return;

      const nodeId = (req.headers['x-node-id'] as string | undefined)?.trim();
      const nodeSecret = (req.headers['x-node-secret'] as string | undefined)?.trim();
      if (!nodeId || !nodeSecret) {
        return res.status(401).json({ error: "x-node-id and x-node-secret headers are required" });
      }
      const nodeRow = await db.execute(sql`
        SELECT id, tenant_id, node_secret FROM cluster_nodes WHERE id = ${nodeId} LIMIT 1
      `);
      const node = (nodeRow.rows as any[])[0];
      if (!node || !node.node_secret) {
        return res.status(401).json({ error: "Unknown node" });
      }
      // Constant-time compare of the per-node secret.
      const a = Buffer.from(nodeSecret);
      const b = Buffer.from(node.node_secret);
      if (a.length !== b.length || !timingSafeEqual(a, b)) {
        return res.status(401).json({ error: "Invalid node secret" });
      }
      const effectiveTenantId: string | null = node.tenant_id ?? null;
      if (!effectiveTenantId) {
        return res.status(403).json({ error: "Node is not bound to a tenant; re-register with tenantId" });
      }

      const { logs } = req.body as {
        logs: Array<{
          timestamp?: string;
          source?: string;
          level?: string;
          category?: string;
          message?: string;
          rawPayload?: any;
          sourceIp?: string;
        }>;
      };

      if (!Array.isArray(logs) || logs.length === 0) {
        return res.status(400).json({ error: "logs[] is required" });
      }

      // Verify the claimed tenantId refers to a real tenant — prevents log injection into arbitrary tenants
      const tenantCheck = await db.execute(sql`SELECT id FROM tenants WHERE id = ${effectiveTenantId} LIMIT 1`);
      const tenantRows = (tenantCheck as any).rows ?? tenantCheck;
      if (!Array.isArray(tenantRows) || tenantRows.length === 0) {
        return res.status(400).json({ error: "Invalid tenantId" });
      }

      const normalizeLevel = (v: string): "error" | "warn" | "info" | "debug" => {
        const s = (v ?? "").toLowerCase();
        if (["emergency", "alert", "critical", "error", "fatal", "severe"].includes(s)) return "error";
        if (["warn", "warning", "notice"].includes(s)) return "warn";
        if (["debug", "trace", "verbose"].includes(s)) return "debug";
        return "info";
      };

      const rows = logs.map((entryIn) => {
        // The forwarder sends the writer's full entry; the declared body type
        // names only the seven columns this receiver used to keep.
        const entry = entryIn as Record<string, any>;
        // Coerce a malformed/Invalid-Date timestamp to now. An Invalid Date is
        // truthy, so `entry.timestamp ? new Date(...)` alone would let it through
        // and Drizzle's toISOString() would throw RangeError, failing the whole
        // batch (and, via the forwarder's retry, poison-pilling it). Mirrors the
        // batchLogWriter guard.
        const ts = entry.timestamp ? new Date(entry.timestamp) : new Date();
        return {
          id: randomUUID(),
          tenantId: effectiveTenantId,
          timestamp: isNaN(ts.getTime()) ? new Date() : ts,
          source: entry.source ?? "forwarded",
          level: normalizeLevel(entry.level ?? "info"),
          category: entry.category ?? "forwarded",
          message: entry.message ?? "",
          sourceIp: entry.sourceIp,
          // The node already parsed, normalized and scored the row before
          // forwarding it; this receiver kept only seven of its columns and
          // threw away the destination, port, protocol, action, user, IOCs and
          // the whole normalized document (D1, 2026-10-14). Everything the
          // forwarder sent is kept, port-clamped as the writer would.
          destinationIp: typeof entry.destinationIp === "string" ? entry.destinationIp : undefined,
          port: Number.isInteger(Number(entry.port)) && Number(entry.port) >= 0 && Number(entry.port) <= 65535 ? Number(entry.port) : undefined,
          protocol: typeof entry.protocol === "string" ? entry.protocol.slice(0, 50) : undefined,
          action: typeof entry.action === "string" ? entry.action.slice(0, 100) : undefined,
          user: typeof entry.user === "string" ? entry.user.slice(0, 255) : undefined,
          threatScore: typeof entry.threatScore === "number" ? entry.threatScore : undefined,
          iocs: Array.isArray(entry.iocs) ? entry.iocs.filter((x: unknown) => typeof x === "string").slice(0, 200) : undefined,
          normalizedPayload: entry.normalizedPayload && typeof entry.normalizedPayload === "object" && !Array.isArray(entry.normalizedPayload) ? entry.normalizedPayload : undefined,
          rawPayload: entry.rawPayload ?? {},
          sourceAgentType: "direct_api" as const,
          ingestBatchId: randomUUID(),
        };
      });

      // Chunk the insert. A single multi-row INSERT binds 11 params/row, so a
      // batch of ~5,958+ rows blows past Postgres's 65,535 bind-parameter limit
      // and the statement throws — which, via the forwarder's whole-buffer retry,
      // poison-pills the tenant's queue permanently. Bounded chunks keep every
      // statement well under the limit.
      const INSERT_CHUNK = 1000;
      for (let i = 0; i < rows.length; i += INSERT_CHUNK) {
        await db.insert(securityLogs).values(rows.slice(i, i + INSERT_CHUNK) as any);
      }

      log.info(`Forwarded ${rows.length} logs from node ${nodeId} (tenant ${effectiveTenantId})`);
      return res.json({ accepted: rows.length });
    } catch (error: any) {
      log.error(`Error forwarding logs: ${error?.message ?? String(error)}`, { stack: error?.stack });
      return res.status(500).json({ error: "Internal server error" });
    }
  }));

  // Ensure tables exist when routes are registered
  ensureClusterNodesTable().catch((err) =>
    log.error(`Failed to create cluster_nodes table: ${err?.message ?? String(err)}`, { stack: err?.stack })
  );
  ensureEnrollmentTokensTable().catch((err) =>
    log.error(`Failed to create cluster_enrollment_tokens table: ${err?.message ?? String(err)}`, { stack: err?.stack })
  );
}

// ── Health monitor ────────────────────────────────────────────────────────────

export async function startNodeHealthMonitor(): Promise<void> {
  // Double-start guard — checked BEFORE the await too (two concurrent starts
  // would otherwise both pass the later check; matches fleetMonitor).
  if (_healthTimer) return;
  // Ensure table exists before starting monitor
  await ensureClusterNodesTable();

  const checkOfflineNodes = async () => {
    try {
      const result = await db.execute(sql`
        UPDATE cluster_nodes
        SET status = 'offline'
        WHERE status != 'offline'
          AND last_heartbeat < NOW() - INTERVAL '90 seconds'
        RETURNING id, node_name
      `);

      const updated = result.rows as Array<{ id: string; node_name: string }>;
      if (updated.length > 0) {
        log.warn(`Marked ${updated.length} node(s) offline due to missed heartbeat`, {
          nodes: updated.map((r) => r.node_name),
        });
      }
    } catch (error: any) {
      log.error(`Health monitor error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    }
  };

  if (_healthTimer) return; // don't double-start
  // checkOfflineNodes catches everything internally, so this cannot reject —
  // the arrow makes that explicit to the reader and to the type checker,
  // instead of handing setInterval a promise-returning function.
  _healthTimer = setInterval(() => { void checkOfflineNodes(); }, 60_000);
  _healthTimer.unref?.();
  log.info("Node health monitor started (60s interval, 90s timeout)");
}

let _healthTimer: NodeJS.Timeout | null = null;
// Stop the monitor — lets a demoted cluster leader shut this singleton engine down.
export function stopNodeHealthMonitor(): void {
  if (_healthTimer) { clearInterval(_healthTimer); _healthTimer = null; }
}
