/**
 * Agent inventory API.
 *
 *   GET /api/estate/ai-agents?hours=24
 *
 * (Neither under /api/ai… nor /api/agent…: the first is the AI configuration
 * surface, read by an API key only with read:ai, and the second is the
 * endpoint-agent fleet. This is a view of security_logs, read with read:logs —
 * tests/api-key-ai-read-scope.test.ts and tests/api-key-agent-fleet-scope.test.ts
 * hold those two boundaries.)
 *
 * The list server/agentInventory.ts builds, for the caller's tenant, from the
 * last `hours` (1–168) of logs. The database is asked only for lines that can
 * be evidence (one case-insensitive pattern over the message and the parsed
 * command line), newest first and capped; `truncated` says when the cap was
 * hit, in which case the list is the newest part of the truth and not all of it.
 */
import type { Express, Request, Response, NextFunction, RequestHandler } from "express";
import { sql } from "drizzle-orm";
import { db } from "./db";
import { isAuthenticated } from "./auth";
import { enforceTenantIsolation } from "./security";
import { createChildLogger } from "./logger";
import { buildAgentInventory, INVENTORY_SQL_PREFILTER, type InventoryLog } from "./agentInventory";

const log = createChildLogger("agent-inventory");

/** Lines read per request. */
export const INVENTORY_ROW_CAP = 20_000;

export async function agentInventoryFor(tenantId: string, hours: number) {
  const h = Math.max(1, Math.min(Math.floor(hours) || 24, 168));
  const since = new Date(Date.now() - h * 3600_000);
  const res = await db.execute(sql`
    SELECT id, timestamp, source, "user", source_ip AS "sourceIp", message,
           normalized_payload->'process'->>'command_line' AS "processCommandLine"
      FROM security_logs
     WHERE tenant_id = ${tenantId}
       AND timestamp >= ${since}
       AND (message ~* ${INVENTORY_SQL_PREFILTER} OR normalized_payload->'process'->>'command_line' ~* ${INVENTORY_SQL_PREFILTER})
     ORDER BY timestamp DESC
     LIMIT ${INVENTORY_ROW_CAP + 1}`);
  const rows = ((res as any).rows ?? []) as InventoryLog[];
  const truncated = rows.length > INVENTORY_ROW_CAP;
  // Shells driven at a model's pace in the same window, as the behaviour engine recorded them.
  const pacedRes = await db.execute(sql`
    SELECT evidence_data AS e, detected_at AS at, description
      FROM ueba_anomalies
     WHERE tenant_id = ${tenantId} AND anomaly_type = 'agent_pace' AND detected_at >= ${since}
     ORDER BY detected_at DESC
     LIMIT 500`);
  const paced = (((pacedRes as any).rows ?? []) as Array<{ e: any; at: string | Date; description: string }>).flatMap((r) => {
    const host = typeof r.e?.host === "string" ? r.e.host : null;
    const user = /^"([^"]+)"/.exec(r.description ?? "")?.[1] ?? null;
    if (!host || !user) return [];
    const at = new Date(r.at).getTime();
    return [{ host, user, firstTs: at - (Number(r.e?.spanSeconds) || 0) * 1000, lastTs: at, calls: Number(r.e?.calls) || 0, sample: Array.isArray(r.e?.sample) ? String(r.e.sample[0] ?? "") : "" }];
  });
  const agents = buildAgentInventory(truncated ? rows.slice(0, INVENTORY_ROW_CAP) : rows, paced);
  return { hours: h, since: since.toISOString(), linesRead: Math.min(rows.length, INVENTORY_ROW_CAP), truncated, agents };
}

function getInventory(req: Request, res: Response): void {
  const tenantId = (req as any).tenantId as string;
  agentInventoryFor(tenantId, Number(req.query.hours))
    .then((out) => { res.json(out); })
    .catch((err: any) => {
      log.error(`GET /agent-inventory error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ message: "Internal server error" });
    });
}

const guard = (fn: (req: Request, res: Response, next: NextFunction) => unknown): RequestHandler =>
  (req, res, next) => { Promise.resolve(fn(req, res, next)).catch(next); };

export function registerAgentInventoryRoutes(app: Express): void {
  app.get("/api/estate/ai-agents", guard(isAuthenticated), guard(enforceTenantIsolation), getInventory);
}
