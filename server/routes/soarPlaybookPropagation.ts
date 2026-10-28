/**
 * SOAR playbooks across the tenant hierarchy (phase 2b, policy propagation) —
 * the API's half: what a child may read, what it may not change, where a run
 * it asks for lands, and its opt-out.
 *
 *   POST   /api/soar/playbooks/:id/opt-out     a child switches an inherited playbook off for ITSELF (content_developer+)
 *   DELETE /api/soar/playbooks/:id/opt-out     …and back on
 *   GET    /api/soar/playbooks/:id/opt-outs    the OWNER's view: which children opted out, when, by whom
 *
 * The playbook routes themselves stay in server/routes.ts and call the
 * guards here in place of assertTenantAccess: an inherited playbook the
 * child may see (every link on the path has parent_visible_to_child on) is
 * readable there — listed, GET /:id, its steps, a dry run, an export — under
 * the child's own tenant id with the owner's NAME, with none of the owner's
 * author or estate-wide counters; a write to it answers 403
 * inherited_playbook_read_only naming the owner; one the links keep hidden
 * is the 404 it always was. A manual run of an inherited playbook from the
 * child runs IN the child (server/inheritedPlaybooks.ts).
 */
import type { Express, Request, Response } from "express";
import { and, eq, inArray } from "drizzle-orm";
import { db } from "../db";
import { soarPlaybooks } from "@shared/schema";
import { isAuthenticated } from "../auth";
import { requireContentDev } from "../rbac";
import { apiLimiter, assertTenantAccess, enforceTenantIsolation } from "../security";
import { asyncHandler } from "../lib/asyncHandler";
import { storage } from "../storage";
import {
  PLAYBOOK_CONTENT, answerInheritedReadOnly, clearOptOutsOfContent, inheritedRowFor, presentInherited, type InheritedRow,
} from "../inheritedContent";
import { optOutHandlersFor } from "../inheritedOptOut";
import { playbookReachesTenant, type PlaybookRow } from "../inheritedPlaybooks";

type Hit = { item: InheritedRow<PlaybookRow>; ownerName: string | null };

/** The inherited playbook a child may SEE, by id — null while hidden, not reaching, or unknown. */
export async function inheritedPlaybookFor(viewer: string, id: string): Promise<Hit | null> {
  return inheritedRowFor<PlaybookRow>(viewer, PLAYBOOK_CONTENT, async (visibleOwners) => {
    const [row] = await db.select().from(soarPlaybooks)
      .where(and(eq(soarPlaybooks.id, id), inArray(soarPlaybooks.tenantId, visibleOwners), eq(soarPlaybooks.appliesToChildren, true)))
      .limit(1);
    return row ?? null;
  });
}

/**
 * The shape an inherited playbook takes in a CHILD's response: under the
 * viewer's tenant with the owner's name; no author, no last editor, and none
 * of the owner's estate-wide run counters (the child's own executions list
 * holds its runs).
 */
export function presentInheritedPlaybook(item: InheritedRow<PlaybookRow>, viewer: string, ownerName: string | null): Record<string, unknown> {
  return {
    ...presentInherited(item, viewer, ownerName, ["createdBy", "lastModifiedBy"]),
    executionCount: null, successCount: null, failureCount: null, lastExecutedAt: null,
  };
}

/** The viewer's workspace tenant, and the inherited playbook it may see with this id (cached on the request). */
async function inheritedHitFor(req: any, playbook: PlaybookRow): Promise<Hit | null> {
  const tenantId: string | null = req.tenantId ?? null;
  if (!tenantId || !playbook.tenantId || playbook.tenantId === tenantId || playbook.appliesToChildren !== true) return null;
  if (req.__inheritedPlaybook?.item?.row?.id === playbook.id) return req.__inheritedPlaybook;
  const hit = await inheritedPlaybookFor(tenantId, playbook.id).catch(() => null);
  if (hit) req.__inheritedPlaybook = hit;
  return hit;
}

/** A read (GET /:id, steps, dry run, export): the tenant's own playbook, or an inherited one it may see; else assertTenantAccess's 404. */
export async function assertPlaybookReadable(req: Request, res: Response, playbook: PlaybookRow): Promise<boolean> {
  if (await inheritedHitFor(req, playbook)) return true;
  return assertTenantAccess(req, res, playbook.tenantId, "Playbook");
}

/** A write: an inherited playbook the tenant may see is a 403 that says where to change it; anything else is assertTenantAccess's answer. */
export async function assertPlaybookWritable(req: Request, res: Response, playbook: PlaybookRow): Promise<boolean> {
  const hit = await inheritedHitFor(req, playbook);
  if (hit) { answerInheritedReadOnly(res, PLAYBOOK_CONTENT, hit); return false; }
  return assertTenantAccess(req, res, playbook.tenantId, "Playbook");
}

/**
 * A run asked for from this workspace: its own playbook, or an inherited one
 * the workspace may see AND is subject to (not opted out) — it then runs in
 * the workspace's tenant. Anything else is the 403 Forbidden the route
 * always gave for a playbook outside the workspace.
 */
export async function assertPlaybookExecutable(req: Request, res: Response, playbook: PlaybookRow): Promise<boolean> {
  const tenantId: string | null = (req as any).tenantId ?? null;
  if (playbook.tenantId === tenantId) return true;
  const hit = await inheritedHitFor(req, playbook);
  if (hit && hit.item.optOut === null && tenantId && await playbookReachesTenant(playbook, tenantId).catch(() => false)) return true;
  res.status(403).json({ message: "Forbidden" });
  return false;
}

/** GET /:id's body: the row as it is for the owner, or presented read-only for a child that may see it. */
export function presentPlaybookForViewer(req: Request, playbook: PlaybookRow, steps: unknown[]): Record<string, unknown> {
  const hit: Hit | undefined = (req as any).__inheritedPlaybook;
  if (hit && hit.item.row.id === playbook.id) return { ...presentInheritedPlaybook(hit.item, (req as any).tenantId, hit.ownerName), steps };
  return { ...playbook, steps };
}

/** The owner's delete, with its children's opt-outs. */
export async function deletePlaybookWithOptOuts(id: string, tenantId: string | undefined): Promise<void> {
  await storage.deleteSoarPlaybook(id, tenantId);
  await clearOptOutsOfContent(PLAYBOOK_CONTENT, id).catch(() => undefined);
}

const optOut = optOutHandlersFor<PlaybookRow>({
  contentType: PLAYBOOK_CONTENT,
  idKey: "playbookId",
  appliesFrom: "the next alert or offense in your tenant",
  ownRow: async (tenantId, id) => { const p = await storage.getSoarPlaybook(id); return p && p.tenantId === tenantId ? p : null; },
  inheritedFor: inheritedPlaybookFor,
});

export function registerSoarPlaybookPropagationRoutes(app: Express): void {
  // A child tenant's opt-out of an inherited playbook (where the owner allows
  // it), and the owner's view of which children opted out.
  // `enforceTenantIsolation` is an async middleware that answers or calls next()
  // itself; the lint rule cannot see that (same note as server/tuningRoutes.ts).
  // eslint-disable-next-line @typescript-eslint/no-misused-promises
  app.post("/api/soar/playbooks/:id/opt-out", apiLimiter, isAuthenticated, requireContentDev, enforceTenantIsolation, asyncHandler(async (req: Request, res: Response) => optOut.optOut(req, res)));
  // eslint-disable-next-line @typescript-eslint/no-misused-promises
  app.delete("/api/soar/playbooks/:id/opt-out", apiLimiter, isAuthenticated, requireContentDev, enforceTenantIsolation, asyncHandler(async (req: Request, res: Response) => optOut.optIn(req, res)));
  // eslint-disable-next-line @typescript-eslint/no-misused-promises
  app.get("/api/soar/playbooks/:id/opt-outs", apiLimiter, isAuthenticated, enforceTenantIsolation, asyncHandler(async (req: Request, res: Response) => optOut.optOuts(req, res)));
}
