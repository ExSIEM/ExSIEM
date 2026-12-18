/**
 * Content packs — rules and parsers exported as a signed file and imported
 * into one tenant or many (server/contentPack.ts has the format and the rules).
 *
 *   GET    /api/content-packs/signing-key              this server's pack-signing public key
 *   GET    /api/content-packs/targets                  the tenants the caller may import into
 *   GET    /api/content-packs/trusted-signers          signers this tenant trusts
 *   POST   /api/content-packs/trusted-signers          trust a signer (admin)
 *   DELETE /api/content-packs/trusted-signers/:keyId   stop trusting one (admin)
 *   POST   /api/content-packs/export                   a pack of this tenant's rules and parsers
 *   POST   /api/content-packs/preview                  what an import WOULD do — writes nothing
 *   POST   /api/content-packs/import                   import into the chosen tenants
 *
 * WHICH TENANTS. The tenant the request is in, always. A superadmin: any
 * tenant. Anyone else: the tenants below their home tenant where every link
 * gives them "manage" access — never one they may only triage in, and never
 * one reached only by a grant (switch to it and import there). The list is
 * decided here from the hierarchy on every request; a tenant id in the body
 * that is not on it refuses the WHOLE request before anything is written.
 */
import type { Express, Request, Response } from "express";
import { inArray } from "drizzle-orm";
import { descendantsOf } from "@shared/tenantHierarchy";
import { tenants } from "@shared/schema";
import { db } from "../db";
import { isAuthenticated } from "../auth";
import { requireAdmin, requireContentDev } from "../rbac";
import { SecurityEvents, apiLimiter, auditLog, enforceTenantIsolation, requestTenantId } from "../security";
import { asyncHandler } from "../lib/asyncHandler";
import { getHierarchy } from "../tenantHierarchy";
import { AI_AGENT_VERSION } from "../aiAgentIdentity";
import { CacheService } from "../cacheService";
import { refreshCustomParsers } from "../customParserEngine";
import { actorFromRequest, recordRuleVersion } from "../ruleVersioning";
import {
  PACK_MAX_TARGETS, addTrustedSigner, addPlatformSigner, removePlatformSigner, checkPackItems, conflictsIn, exportPack, importInto, listTrustedSigners,
  packSigningKey, removeTrustedSigner, verifyPack, type CheckedItem, type ContentPack,
} from "../contentPack";
import { createChildLogger } from "../logger";

const log = createChildLogger("content-pack-routes");

export interface PackTarget { id: string; name: string; path: string[]; current: boolean }

/** The tenants this request may import into, the current one first. */
export async function packTargetsFor(req: any): Promise<PackTarget[]> {
  const current = requestTenantId(req);
  const home: string | null = req.homeTenantId ?? req.user?.tenantId ?? null;
  const ids = new Map<string, string[]>();
  if (current) ids.set(current, []);
  if (req.isSuperAdmin === true) {
    const all = await db.select({ id: tenants.id }).from(tenants).limit(20_000);
    for (const t of all) if (!ids.has(t.id)) ids.set(t.id, []);
  } else if (home) {
    try {
      const snap = await getHierarchy();
      for (const d of descendantsOf(snap, home)) if (d.access === "manage" && !ids.has(d.tenantId)) ids.set(d.tenantId, d.path.slice(1, -1));
    } catch (e: any) {
      // An unreadable hierarchy reaches nothing below — the rule everywhere else.
      log.warn(`tenant hierarchy unreadable — content-pack targets are the current tenant only: ${e?.message ?? String(e)}`);
    }
  }
  const all = [...ids.keys()];
  if (all.length === 0) return [];
  const pathIds = [...new Set([...ids.values()].flat())];
  const rows = await db.select({ id: tenants.id, name: tenants.name }).from(tenants).where(inArray(tenants.id, [...new Set([...all, ...pathIds])]));
  const nameOf = new Map<string, string>(rows.map((r: any) => [String(r.id), String(r.name)]));
  return all
    .filter((id) => nameOf.has(id))
    .map((id) => ({ id, name: nameOf.get(id)!, path: (ids.get(id) ?? []).map((p) => nameOf.get(p) ?? p), current: id === current }))
    .sort((a, b) => Number(b.current) - Number(a.current) || [...a.path, a.name].join("\u0000").localeCompare([...b.path, b.name].join("\u0000")));
}

const strings = (v: unknown, max: number): string[] | null =>
  Array.isArray(v) && v.length <= max && v.every((x) => typeof x === "string" && x.length > 0 && x.length <= 200) ? (v as string[]) : null;

const summarise = (items: CheckedItem[]) => ({
  rules: { total: items.filter((i) => i.kind === "rule").length, ok: items.filter((i) => i.kind === "rule" && i.ok).length },
  parsers: { total: items.filter((i) => i.kind === "parser").length, ok: items.filter((i) => i.kind === "parser" && i.ok).length },
  refused: items.filter((i) => !i.ok).map((i) => ({ kind: i.kind, name: i.name, reason: i.reason })),
});

/** The request's targets, resolved against what the caller may reach — or the refusal to send. */
async function resolveTargets(req: any): Promise<{ ok: true; targets: PackTarget[] } | { ok: false; status: number; body: Record<string, unknown> }> {
  const allowed = await packTargetsFor(req);
  const current = allowed.find((t) => t.current);
  const asked = req.body?.targets === undefined ? (current ? [current.id] : []) : strings(req.body.targets, PACK_MAX_TARGETS);
  if (!asked) return { ok: false, status: 400, body: { error: `targets must be a list of at most ${PACK_MAX_TARGETS} tenant ids` } };
  if (asked.length === 0) return { ok: false, status: 400, body: { error: "Choose at least one tenant to import into" } };
  const byId = new Map(allowed.map((t) => [t.id, t]));
  const unique = [...new Set(asked)];
  const denied = unique.filter((id) => !byId.has(id));
  // Refused whole, and without saying whether the tenant exists.
  if (denied.length > 0) return { ok: false, status: 403, body: { error: "You may not import into every tenant you named — nothing was imported", notAllowed: denied } };
  return { ok: true, targets: unique.map((id) => byId.get(id)!) };
}

export function registerContentPackRoutes(app: Express): void {
  // The isolation middleware is async; wrapped so a rejection reaches Express, and
  // named as itself for the route inventory (the pattern of routes/tenantHierarchy.ts).
  const tenantIsolation = asyncHandler(enforceTenantIsolation);
  Object.defineProperty(tenantIsolation, "name", { value: "enforceTenantIsolation" });

  app.get("/api/content-packs/signing-key", apiLimiter, isAuthenticated, tenantIsolation, asyncHandler(async (_req: Request, res: Response) => {
    res.json(packSigningKey());
  }));

  app.get("/api/content-packs/targets", apiLimiter, isAuthenticated, requireContentDev, tenantIsolation, asyncHandler(async (req: Request, res: Response) => {
    res.set("Cache-Control", "no-store, private");
    res.json({ targets: await packTargetsFor(req) });
  }));

  app.get("/api/content-packs/trusted-signers", apiLimiter, isAuthenticated, tenantIsolation, asyncHandler(async (req: Request, res: Response) => {
    const tenantId = requestTenantId(req);
    if (!tenantId) return res.status(400).json({ error: "Tenant context required" });
    res.json({ own: packSigningKey(), signers: await listTrustedSigners(tenantId) });
  }));

  app.post("/api/content-packs/trusted-signers", apiLimiter, isAuthenticated, requireAdmin, tenantIsolation, asyncHandler(async (req: Request, res: Response) => {
    const tenantId = requestTenantId(req);
    if (!tenantId) return res.status(400).json({ error: "Tenant context required" });
    const publicKey = typeof req.body?.publicKey === "string" ? req.body.publicKey.trim() : "";
    const label = typeof req.body?.label === "string" ? req.body.label.trim() : "";
    if (!label || label.length > 120) return res.status(400).json({ error: "label is required (who this signer is), at most 120 characters" });
    const userId = (req.user as any)?.id ?? null;
    // scope "platform": trusted by every tenant on this server. One list for
    // the whole deployment is superadmin work.
    const platform = req.body?.scope === "platform";
    if (platform && (req as any).isSuperAdmin !== true) return res.status(403).json({ error: "Trusting a signer for every tenant is done by a superadmin" });
    const signer = platform ? await addPlatformSigner(publicKey, label, userId) : await addTrustedSigner(tenantId, publicKey, label, userId);
    if (!signer) return res.status(400).json({ error: "publicKey is not an Ed25519 public key — paste the \"publicKey\" another server shows under its pack-signing key" });
    auditLog(SecurityEvents.CONFIG_CHANGE, { userId, tenantId, action: "content_pack_signer_trusted", keyId: signer.keyId, label, scope: signer.scope }, req);
    res.status(201).json(signer);
  }));

  app.delete("/api/content-packs/trusted-signers/:keyId", apiLimiter, isAuthenticated, requireAdmin, tenantIsolation, asyncHandler(async (req: Request, res: Response) => {
    const tenantId = requestTenantId(req);
    if (!tenantId) return res.status(400).json({ error: "Tenant context required" });
    const platform = req.query?.scope === "platform";
    if (platform && (req as any).isSuperAdmin !== true) return res.status(403).json({ error: "A signer trusted for every tenant is removed by a superadmin" });
    const removed = platform ? await removePlatformSigner(String(req.params.keyId)) : await removeTrustedSigner(tenantId, String(req.params.keyId));
    if (!removed) return res.status(404).json({ error: platform ? "No platform-wide signer with that key id" : "No signer with that key id is trusted by this tenant (one trusted for every tenant is removed with scope=platform)" });
    auditLog(SecurityEvents.CONFIG_CHANGE, { userId: (req.user as any)?.id ?? null, tenantId, action: "content_pack_signer_removed", keyId: req.params.keyId, scope: platform ? "platform" : "tenant" }, req);
    res.json({ removed: true });
  }));

  app.post("/api/content-packs/export", apiLimiter, isAuthenticated, requireContentDev, tenantIsolation, asyncHandler(async (req: Request, res: Response) => {
    const tenantId = requestTenantId(req);
    if (!tenantId) return res.status(400).json({ error: "Tenant context required" });
    const name = typeof req.body?.name === "string" ? req.body.name.trim() : "";
    const description = typeof req.body?.description === "string" ? req.body.description.trim() : "";
    const ruleIds = strings(req.body?.ruleIds ?? [], 5_000), parserIds = strings(req.body?.parserIds ?? [], 1_000);
    if (!name || name.length > 200) return res.status(400).json({ error: "name is required, at most 200 characters" });
    if (description.length > 4000) return res.status(400).json({ error: "description is at most 4,000 characters" });
    if (!ruleIds || !parserIds) return res.status(400).json({ error: "ruleIds and parserIds must be lists of ids" });
    if (ruleIds.length + parserIds.length === 0) return res.status(400).json({ error: "Choose at least one rule or parser to export" });
    const { pack, missing } = await exportPack(tenantId, { name, description, ruleIds, parserIds, version: AI_AGENT_VERSION });
    // An id that is not this tenant's own row — another tenant's, an inherited one, or unknown — is the same answer.
    if (missing.rules.length + missing.parsers.length > 0) return res.status(404).json({ error: "Some of the chosen items are not this tenant's own rules or parsers — nothing was exported", missing });
    auditLog(SecurityEvents.CONFIG_CHANGE, { userId: (req.user as any)?.id ?? null, tenantId, action: "content_pack_exported", name, rules: pack.rules.length, parsers: pack.parsers.length, digest: pack.digest }, req);
    res.setHeader("Content-Disposition", `attachment; filename="${name.replace(/[^A-Za-z0-9._-]+/g, "-").slice(0, 80) || "content-pack"}.exsiem-pack.json"`);
    res.json(pack);
  }));

  app.post("/api/content-packs/preview", apiLimiter, isAuthenticated, requireContentDev, tenantIsolation, asyncHandler(async (req: Request, res: Response) => {
    const tenantId = requestTenantId(req);
    if (!tenantId) return res.status(400).json({ error: "Tenant context required" });
    const verification = verifyPack(req.body?.pack, await listTrustedSigners(tenantId));
    if (!verification.ok) return res.status(400).json({ error: verification.reason });
    const resolved = await resolveTargets(req);
    if (!resolved.ok) return res.status(resolved.status).json(resolved.body);
    const pack = req.body.pack as ContentPack;
    const items = checkPackItems(pack);
    const perTenant = [];
    for (const t of resolved.targets) perTenant.push({ tenantId: t.id, tenantName: t.name, conflicts: await conflictsIn(t.id, items) });
    res.json({
      pack: { name: pack.name, description: pack.description ?? "", createdAt: pack.createdAt ?? null, exportedBy: pack.exportedBy ?? null },
      verification,
      needsAcceptUnverified: !verification.trusted,
      items: items.map((i) => ({ kind: i.kind, name: i.name, ok: i.ok, reason: i.reason })),
      summary: summarise(items),
      targets: perTenant,
    });
  }));

  app.post("/api/content-packs/import", apiLimiter, isAuthenticated, requireContentDev, tenantIsolation, asyncHandler(async (req: Request, res: Response) => {
    const tenantId = requestTenantId(req);
    if (!tenantId) return res.status(400).json({ error: "Tenant context required" });
    const userId = (req.user as any)?.id ?? null;
    const verification = verifyPack(req.body?.pack, await listTrustedSigners(tenantId));
    if (!verification.ok) return res.status(400).json({ error: verification.reason });
    if (!verification.trusted && req.body?.acceptUnverified !== true) {
      return res.status(409).json({
        error: verification.signed
          ? `This pack is signed by a key this tenant does not trust (${verification.keyId}). Trust the signer, or confirm the import with acceptUnverified.`
          : "This pack is not signed. Confirm the import with acceptUnverified.",
        verification, needsAcceptUnverified: true,
      });
    }
    const onConflict = req.body?.onConflict === undefined ? "skip" : req.body.onConflict;
    if (onConflict !== "skip" && onConflict !== "rename" && onConflict !== "replace") return res.status(400).json({ error: "onConflict is \"skip\" (leave the existing one), \"rename\" (import beside it under a new name) or \"replace\" (update the existing one)" });
    // Updating detection content that is already in use is allowed only from a
    // signer this tenant trusts: acceptUnverified admits new items a person has
    // reviewed, it does not let an unsigned file rewrite rules that are live.
    if (onConflict === "replace" && !verification.trusted) {
      return res.status(409).json({ error: "Existing rules and parsers are updated only from a pack signed by a signer this tenant trusts. Trust the signer first, or import beside the existing ones.", verification, needsTrustedSigner: true });
    }
    const resolved = await resolveTargets(req);
    if (!resolved.ok) return res.status(resolved.status).json(resolved.body);
    const pack = req.body.pack as ContentPack;
    const items = checkPackItems(pack);
    const enable = req.body?.enable === true;
    const actor = actorFromRequest(req);
    const results = [];
    let parsersChanged = false;
    for (const t of resolved.targets) {
      const r = await importInto(t.id, items, { enable, onConflict, userId });
      for (const rule of r.createdRules ?? []) {
        await recordRuleVersion({ tenantId: t.id, ruleId: rule.id, rule, action: "created", actor }).catch((e: any) => log.warn(`version history for imported rule ${rule.id} not recorded: ${e?.message ?? String(e)}`));
      }
      for (const rule of r.replacedRules ?? []) {
        await recordRuleVersion({ tenantId: t.id, ruleId: rule.id, rule, action: "updated", actor }).catch((e: any) => log.warn(`version history for replaced rule ${rule.id} not recorded: ${e?.message ?? String(e)}`));
      }
      if (r.rules.imported.length + r.rules.replaced.length > 0) CacheService.getInstance().deletePattern("query", `^corrules:${t.id}:`);
      if (r.parsers.imported.length + r.parsers.replaced.length > 0) parsersChanged = true;
      auditLog(SecurityEvents.CONFIG_CHANGE, {
        userId, tenantId: t.id, action: "content_pack_imported", pack: pack.name, digest: verification.digest,
        signedBy: verification.keyId, trustedSigner: verification.trusted, enabled: enable,
        rules: r.rules.imported.length, parsers: r.parsers.imported.length, skipped: r.rules.skipped.length + r.parsers.skipped.length, failed: !!r.error,
        replacedRules: r.rules.replaced, replacedParsers: r.parsers.replaced,
      }, req);
      const { createdRules: _rows, replacedRules: _replaced, ...sendable } = r;
      results.push({ ...sendable, tenantName: t.name });
    }
    if (parsersChanged) await refreshCustomParsers().catch((e: any) => log.warn(`custom parsers not reloaded after an import: ${e?.message ?? String(e)}`));
    const failed = results.filter((r) => r.error).length;
    res.status(failed === results.length ? 500 : 201).json({
      pack: { name: pack.name }, verification, enabled: enable, summary: summarise(items), results,
      imported: { rules: results.reduce((n, r) => n + r.rules.imported.length, 0), parsers: results.reduce((n, r) => n + r.parsers.imported.length, 0), tenants: results.length - failed },
      replaced: { rules: results.reduce((n, r) => n + r.rules.replaced.length, 0), parsers: results.reduce((n, r) => n + r.parsers.replaced.length, 0) },
    });
  }));
}
