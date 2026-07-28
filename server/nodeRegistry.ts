import type { Express } from "express";
import { db } from "./db";
import { sql } from "drizzle-orm";
import { securityLogs } from "@shared/schema";
import { isAuthenticated } from "./auth";
import { apiLimiter } from "./security";
import { createChildLogger } from "./logger";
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
  app.post("/api/cluster/nodes/register", apiLimiter, async (req: any, res) => {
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

      // Normalize empty-string tenantId to null. cluster_nodes.tenant_id is a
      // VARCHAR (no FK yet), but the convention everywhere else in the schema
      // is "missing" == NULL not "". Passing '' as a tenant id silently
      // mismatches every legitimate lookup later.
      const effectiveTenantIdForRegister: string | null =
        (tenantId && tenantId.trim().length > 0) ? tenantId.trim() : null;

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
        RETURNING id, node_secret
      `);

      const rows = result.rows as Array<{ id: string; node_secret: string }>;
      const row = rows[0];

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
  });

  // POST /api/cluster/nodes/heartbeat
  // Requires the same x-node-id + x-node-secret combination as /logs/forward,
  // so a node can only update its own metrics. Previously any node holding
  // the shared CLUSTER_KEY could pump fake EPS / heartbeat values for any
  // other node by setting the nodeId field in the body.
  app.post("/api/cluster/nodes/heartbeat", apiLimiter, async (req: any, res) => {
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
  });

  // GET /api/cluster/nodes
  app.get("/api/cluster/nodes", isAuthenticated, async (req: any, res) => {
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
  });

  // DELETE /api/cluster/nodes/:id
  app.delete("/api/cluster/nodes/:id", isAuthenticated, async (req: any, res) => {
    try {
      const userRole = req.user?.role /* server-stamped DB role only; never the IdP claim */;
      if (userRole !== "superadmin") {
        return res.status(403).json({ error: "Superadmin access required" });
      }
      const { id } = req.params as { id: string };

      await db.execute(sql`
        UPDATE cluster_nodes SET status = 'offline' WHERE id = ${id}
      `);

      return res.json({ ok: true });
    } catch (error: any) {
      log.error(`Error deleting node: ${error?.message ?? String(error)}`, { stack: error?.stack });
      return res.status(500).json({ error: "Internal server error" });
    }
  });

  // GET /api/cluster/status — accepts /api/system/cluster-status alias too.
  // Can't use the routes.ts URL rewriter because nodeRegistry is registered
  // BEFORE registerRoutes (so unauth heartbeat endpoints aren't shadowed),
  // which means the rewriter sits AFTER us in the Express stack and never
  // catches requests destined for our handlers.
  app.get(["/api/cluster/status", "/api/system/cluster-status"], isAuthenticated, async (_req: any, res) => {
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
  });

  // POST /api/cluster/logs/forward
  // Authenticated via shared CLUSTER_KEY (network/cluster-level) PLUS a
  // per-node x-node-id + x-node-secret (proves which registered node is
  // forwarding). The forwarded logs are written with the *registered* node's
  // tenantId — the body's tenantId is ignored to prevent any node holding
  // the shared CLUSTER_KEY from writing to another tenant.
  app.post("/api/cluster/logs/forward", apiLimiter, async (req: any, res) => {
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

      const rows = logs.map((entry) => {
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
  });

  // Ensure table exists when routes are registered
  ensureClusterNodesTable().catch((err) =>
    log.error(`Failed to create cluster_nodes table: ${err?.message ?? String(err)}`, { stack: err?.stack })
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
  _healthTimer = setInterval(checkOfflineNodes, 60_000);
  _healthTimer.unref?.();
  log.info("Node health monitor started (60s interval, 90s timeout)");
}

let _healthTimer: NodeJS.Timeout | null = null;
// Stop the monitor — lets a demoted cluster leader shut this singleton engine down.
export function stopNodeHealthMonitor(): void {
  if (_healthTimer) { clearInterval(_healthTimer); _healthTimer = null; }
}
