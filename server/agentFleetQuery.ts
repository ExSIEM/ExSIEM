/**
 * Every agent row for a tenant, unbounded by the display-page ceiling
 * storage.getAgents() enforces for pagination (1000, a page size, not a
 * fleet size). Agent Hub's fleet tiles fold over every enrolled agent to
 * build their totals — calling getAgents(tenantId, { limit: 1000 }) for
 * that silently undercounted every tile but the total on a tenant with
 * more than 1000 agents. 50,000 here is a defensive ceiling against a
 * runaway fleet, not a page size: no real deployment approaches it.
 *
 * #StumpIndustriesLLC;)
 */
import { desc, eq, sql } from "drizzle-orm";
import { db } from "./db";
import { agents, type Agent } from "@shared/schema";

export async function getAllAgentsForTenant(tenantId: string): Promise<Agent[]> {
  return await db.select().from(agents)
    .where(eq(agents.tenantId, tenantId))
    .orderBy(sql`${agents.lastHeartbeatAt} ASC NULLS FIRST`, desc(agents.id))
    .limit(50000);
}
