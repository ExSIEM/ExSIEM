/**
 * GET /api/soar/playbooks, GET /api/soar/playbooks/stats, and the playbook
 * name on an execution row.
 *
 * The list handler answers the searched, filtered, paged list with
 * X-Total-Count (see server/soarPlaybookFilter.ts for what it takes). With
 * the tenant hierarchy (phase 2b) the page holds the workspace's own
 * playbooks and, where the links let it see them, the ones it inherits —
 * presented read-only under the workspace's tenant id with the owner's name
 * (server/routes/soarPlaybookPropagation.ts); an own row that applies to
 * child tenants says how many it reaches and how many opted out.
 *
 * withPlaybookNames: the SOAR page named a run's playbook by looking the id
 * up in its own loaded list, so a run of a playbook beyond that list read
 * "Unknown Playbook". The executions list now carries `playbookName` from
 * one lookup over the distinct ids, so the row names the playbook whatever
 * the page has loaded.
 */
import type { Request, Response } from "express";
import { inArray, sql } from "drizzle-orm";
import { soarPlaybooks } from "@shared/schema";
import { db } from "./db";
import { storage } from "./storage";
import { createChildLogger } from "./logger";
import { parseSoarPlaybookFilter } from "./soarPlaybookFilter";
import { PLAYBOOK_CONTENT, optOutCountsFor, optOutsOf, propagationFactsFor, tenantNames } from "./inheritedContent";
import { inheritedPlaybooksFor } from "./inheritedPlaybooks";
import { presentInheritedPlaybook } from "./routes/soarPlaybookPropagation";

const log = createChildLogger("soar-playbooks");

export async function soarPlaybookListHandler(req: Request, res: Response): Promise<void> {
  try {
    const tenantId = (req as any).tenantId as string | undefined;
    const f = parseSoarPlaybookFilter(req.query as Record<string, unknown>);
    const { scope, targets } = await propagationFactsFor(tenantId);
    if (scope.visibleOwners.length) f.inheritedOwners = scope.visibleOwners;
    const [playbooks, total] = await Promise.all([storage.getSoarPlaybooks(tenantId, f), storage.countSoarPlaybooks(tenantId, f)]);
    res.setHeader("X-Total-Count", String(total));
    if (!tenantId) return void res.json(playbooks);
    // The page's inherited rows carry the owner's NAME and this tenant's opt-out;
    // its own propagated rows, how far they reach and who opted out.
    const inheritedRows = playbooks.filter((p) => p.tenantId !== tenantId);
    const [names, optOuts, optOutCounts] = await Promise.all([
      tenantNames(inheritedRows.map((p) => p.tenantId!)),
      inheritedRows.length ? optOutsOf(tenantId, PLAYBOOK_CONTENT) : new Map(),
      targets.length ? optOutCountsFor(playbooks.filter((p) => p.tenantId === tenantId && p.appliesToChildren).map((p) => p.id), PLAYBOOK_CONTENT) : new Map<string, number>(),
    ]);
    res.json(playbooks.map((p) => {
      if (p.tenantId !== tenantId) {
        const optOut = p.childMayDisable ? (optOuts.get(p.id) ?? null) : null;
        return presentInheritedPlaybook({ row: p, ownerTenantId: p.tenantId!, visible: true, optOut }, tenantId, names.get(p.tenantId!) ?? null);
      }
      return { ...p, inherited: false, inheritedBy: p.appliesToChildren ? targets.length : 0, optOutCount: p.appliesToChildren ? (optOutCounts.get(p.id) ?? 0) : 0 };
    }));
  } catch (error: any) {
    log.error(`Error fetching playbooks: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to fetch playbooks" });
  }
}

/**
 * GET /api/soar/playbooks/stats — SQL-counted over EVERY playbook of the
 * workspace (the list caps at a page), plus what the hierarchy adds: the
 * enabled playbooks it inherits from above and is subject to (counted into
 * `total` and `enabled`, listed only where the links allow), and how many
 * of its own apply to child tenants. The run counters on an own propagated
 * playbook already add up the estate: every run keys on the playbook id.
 */
export async function soarPlaybookStatsHandler(req: Request, res: Response): Promise<void> {
  try {
    const tenantId = (req as any).tenantId;
    const result: any = await db.execute(sql`
      SELECT
        COUNT(*)::int                                              AS total,
        COUNT(*) FILTER (WHERE is_enabled)::int                    AS enabled,
        COUNT(*) FILTER (WHERE is_template)::int                   AS templates,
        COUNT(*) FILTER (WHERE COALESCE(execution_count,0) = 0)::int AS never_run,
        COUNT(*) FILTER (WHERE is_enabled AND applies_to_children)::int AS propagated,
        COALESCE(SUM(execution_count), 0)::int                     AS total_executions,
        COALESCE(SUM(success_count), 0)::int                       AS total_successes,
        COALESCE(SUM(failure_count), 0)::int                       AS total_failures,
        ARRAY(SELECT DISTINCT category FROM soar_playbooks WHERE tenant_id = ${tenantId} AND category <> '' ORDER BY 1) AS categories
      FROM soar_playbooks
      WHERE tenant_id = ${tenantId}
    `);
    const r = ((result as any).rows ?? result)[0] ?? {};
    const inherited = tenantId ? (await inheritedPlaybooksFor(tenantId, { subjectTo: true }).catch(() => [])).length : 0;
    const total = (Number(r.total) || 0) + inherited;
    const enabled = (Number(r.enabled) || 0) + inherited;
    const totalExecutions = Number(r.total_executions) || 0;
    const totalSuccesses = Number(r.total_successes) || 0;
    res.json({
      total,
      enabled,
      disabled: total - enabled,
      templates: Number(r.templates) || 0,
      neverRun: Number(r.never_run) || 0,
      totalExecutions,
      totalSuccesses,
      totalFailures: Number(r.total_failures) || 0,
      categories: Array.isArray(r.categories) ? r.categories.map(String) : [],
      successRate: totalExecutions > 0 ? Math.round((totalSuccesses / totalExecutions) * 100) : 0,
      inherited,
      propagated: Number(r.propagated) || 0,
    });
  } catch (error: any) {
    log.error(`Error fetching playbook stats: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to fetch playbook stats" });
  }
}

export async function withPlaybookNames<T extends { playbookId: string | null }>(rows: T[]): Promise<Array<T & { playbookName: string | null }>> {
  const ids = [...new Set(rows.map((r) => r.playbookId).filter((id): id is string => !!id))];
  const names = new Map<string, string>();
  if (ids.length) {
    const found = await db.select({ id: soarPlaybooks.id, name: soarPlaybooks.name }).from(soarPlaybooks).where(inArray(soarPlaybooks.id, ids));
    for (const p of found) names.set(p.id, p.name);
  }
  return rows.map((r) => ({ ...r, playbookName: r.playbookId ? names.get(r.playbookId) ?? null : null }));
}
