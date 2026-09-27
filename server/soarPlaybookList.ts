/**
 * GET /api/soar/playbooks, and the playbook name on an execution row.
 *
 * The list handler answers the searched, filtered, paged list with
 * X-Total-Count (see server/soarPlaybookFilter.ts for what it takes).
 *
 * withPlaybookNames: the SOAR page named a run's playbook by looking the id
 * up in its own loaded list, so a run of a playbook beyond that list read
 * "Unknown Playbook". The executions list now carries `playbookName` from
 * one lookup over the distinct ids, so the row names the playbook whatever
 * the page has loaded.
 */
import type { Request, Response } from "express";
import { inArray } from "drizzle-orm";
import { soarPlaybooks } from "@shared/schema";
import { db } from "./db";
import { storage } from "./storage";
import { createChildLogger } from "./logger";
import { parseSoarPlaybookFilter } from "./soarPlaybookFilter";

const log = createChildLogger("soar-playbooks");

export async function soarPlaybookListHandler(req: Request, res: Response): Promise<void> {
  try {
    const tenantId = (req as any).tenantId as string | undefined;
    const f = parseSoarPlaybookFilter(req.query as Record<string, unknown>);
    const [playbooks, total] = await Promise.all([storage.getSoarPlaybooks(tenantId, f), storage.countSoarPlaybooks(tenantId, f)]);
    res.setHeader("X-Total-Count", String(total));
    res.json(playbooks);
  } catch (error: any) {
    log.error(`Error fetching playbooks: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to fetch playbooks" });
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
