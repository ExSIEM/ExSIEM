/**
 * A child tenant's opt-out of inherited content — ONE handler family for
 * every content type the hierarchy propagates (phase 2b), where the
 * detection-rule routes of phase 2 (server/routes/inheritedRuleRoutes.ts)
 * are the model and keep their own code because their gate pins them:
 *
 *   POST   …/:id/opt-out     a child switches an inherited item off for ITSELF
 *   DELETE …/:id/opt-out     …and back on
 *   GET    …/:id/opt-outs    the OWNER's view: which children opted out, when, by whom, why
 *                            (a child reading its inherited item: its own opt-out only)
 *
 * WHO MAY OPT OUT. Only a tenant the item reaches, only when the owner set
 * child_may_disable on it, and only when the links on the way down let the
 * tenant see the item at all — an inherited item the links keep hidden is a
 * 404 here, as everywhere in the child. The owner's own tenant cannot "opt
 * out" of its own row (it edits it). An opt-out is honoured at the engine's
 * next refresh and only while the owner keeps allowing it.
 *
 * Each route module declares its paths LITERALLY (the static route scan, the
 * scope ratchet and the docs read them from source) and hands the handlers
 * here the two reads that differ per type: the tenant's own row by id, and
 * the inherited row the viewer may see.
 */
import type { Request, Response } from "express";
import { CONTENT_LABEL, clearOptOut, optOutsOfContent, recordOptOut, tenantNames, type ContentType, type InheritedRow, type PropagatableRow } from "./inheritedContent";
import { SecurityEvents, auditLog, requestTenantId } from "./security";
import { createChildLogger } from "./logger";

const log = createChildLogger("inherited-opt-out");

export interface OptOutSpec<T extends PropagatableRow & { name?: string | null }> {
  contentType: ContentType;
  /** The tenant's OWN row with this id, or null. */
  ownRow: (tenantId: string, id: string) => Promise<{ id: string; appliesToChildren?: boolean | null; childMayDisable?: boolean | null } | null | undefined>;
  /** The inherited row the viewer may SEE, or null (hidden, not reaching, unknown). */
  inheritedFor: (tenantId: string, id: string) => Promise<{ item: InheritedRow<T>; ownerName: string | null } | null>;
  /** The key the response names the id under ("ruleId", "searchId", …). */
  idKey: string;
  /** What the response says about when the change takes effect. */
  appliesFrom: string;
  /** Called after a change so an engine's cache drops at once on this worker. */
  afterChange?: (tenantId: string, id: string) => void;
}

export interface OptOutHandlers {
  optOut: (req: Request, res: Response) => Promise<void>;
  optIn: (req: Request, res: Response) => Promise<void>;
  optOuts: (req: Request, res: Response) => Promise<void>;
}

export function optOutHandlersFor<T extends PropagatableRow & { name?: string | null }>(spec: OptOutSpec<T>): OptOutHandlers {
  const label = CONTENT_LABEL[spec.contentType];
  const notFound = { error: `${label.noun[0].toUpperCase()}${label.noun.slice(1)} not found` };

  /** The inherited item a child may act on, or the refusal already sent. */
  async function target(req: Request, res: Response): Promise<{ tenantId: string; item: InheritedRow<T>; ownerName: string | null } | null> {
    const tenantId = requestTenantId(req);
    if (!tenantId) { res.status(400).json({ error: "Tenant context required" }); return null; }
    const id = String(req.params.id);
    if (await spec.ownRow(tenantId, id)) {
      res.status(400).json({ error: `own_${label.code}`, message: `This is your tenant's own ${label.noun}: disable or edit it instead of opting out.` });
      return null;
    }
    const hit = await spec.inheritedFor(tenantId, id);
    if (!hit) { res.status(404).json(notFound); return null; }
    if (hit.item.row.childMayDisable !== true) {
      res.status(403).json({
        error: "child_may_not_disable",
        message: `${hit.ownerName ?? "The parent tenant"} does not allow this inherited ${label.noun} to be switched off here.`,
        inheritedFrom: hit.ownerName,
      });
      return null;
    }
    return { tenantId, item: hit.item, ownerName: hit.ownerName };
  }

  return {
    async optOut(req, res) {
      try {
        const t = await target(req, res);
        if (!t) return;
        const userId = (req.user as any)?.id ?? null;
        const reason = typeof req.body?.reason === "string" ? req.body.reason.slice(0, 500) : null;
        await recordOptOut(t.tenantId, spec.contentType, t.item.row.id, userId, reason);
        spec.afterChange?.(t.tenantId, t.item.row.id);
        auditLog(SecurityEvents.CONFIG_CHANGE, { userId, action: `inherited_${label.code}_opted_out`, [spec.idKey]: t.item.row.id, name: t.item.row.name ?? null, inheritedFrom: t.ownerName, reason, tenantId: t.tenantId }, req);
        res.json({ success: true, [spec.idKey]: t.item.row.id, optedOut: true, inheritedFrom: t.ownerName, appliesFrom: spec.appliesFrom });
      } catch (error: any) {
        log.error(`POST opt-out (${spec.contentType}) failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
        res.status(500).json({ error: `Failed to opt out of the ${label.noun}` });
      }
    },
    async optIn(req, res) {
      try {
        const t = await target(req, res);
        if (!t) return;
        const userId = (req.user as any)?.id ?? null;
        const removed = await clearOptOut(t.tenantId, spec.contentType, t.item.row.id);
        if (removed) {
          spec.afterChange?.(t.tenantId, t.item.row.id);
          auditLog(SecurityEvents.CONFIG_CHANGE, { userId, action: `inherited_${label.code}_opted_in`, [spec.idKey]: t.item.row.id, name: t.item.row.name ?? null, inheritedFrom: t.ownerName, tenantId: t.tenantId }, req);
        }
        res.json({ success: true, [spec.idKey]: t.item.row.id, optedOut: false, changed: removed });
      } catch (error: any) {
        log.error(`DELETE opt-out (${spec.contentType}) failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
        res.status(500).json({ error: `Failed to opt back in to the ${label.noun}` });
      }
    },
    // The owner's view. A child reading its inherited item gets its own
    // opt-out (and nothing about siblings); anyone else, 404.
    async optOuts(req, res) {
      try {
        const tenantId = requestTenantId(req);
        if (!tenantId) return void res.status(400).json({ error: "Tenant context required" });
        const id = String(req.params.id);
        const own = await spec.ownRow(tenantId, id);
        if (own) {
          const rows = await optOutsOfContent(spec.contentType, id);
          const names = await tenantNames(rows.map((r) => r.tenantId));
          res.set("Cache-Control", "no-store, private");
          return void res.json({
            [spec.idKey]: id, appliesToChildren: own.appliesToChildren === true, childMayDisable: own.childMayDisable === true,
            // Recorded opt-outs are listed even while child_may_disable is off: the
            // owner should see what turning it on would honour.
            optOuts: rows.map((r) => ({ tenantId: r.tenantId, tenantName: names.get(r.tenantId) ?? r.tenantId, optedOutAt: r.optedOutAt, optedOutBy: r.optedOutBy, reason: r.reason })),
          });
        }
        const hit = await spec.inheritedFor(tenantId, id);
        if (!hit) return void res.status(404).json(notFound);
        res.set("Cache-Control", "no-store, private");
        res.json({ [spec.idKey]: id, inheritedFrom: hit.ownerName, childMayDisable: hit.item.row.childMayDisable === true, optedOut: hit.item.optOut !== null, optOut: hit.item.optOut });
      } catch (error: any) {
        log.error(`GET opt-outs (${spec.contentType}) failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
        res.status(500).json({ error: "Failed to read opt-outs" });
      }
    },
  };
}
