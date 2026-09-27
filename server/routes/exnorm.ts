/**
 * ExNorm — the normalized data model, over HTTP.
 *
 * GET /api/exnorm            the whole model: every data model, its fields,
 *                            each field's short name, aliases, ingest keys,
 *                            storage and CIM name. Static product vocabulary
 *                            (shared/exnorm.ts), the same on every tenant, so
 *                            it is cached like the ExQL syntax reference.
 * GET /api/exnorm/resolve    ?field=<spelling> — what the running engines make
 *                            of one spelling: the field it means and the exact
 *                            ExQL column or JSONB path the search engine
 *                            executes it against. The answer comes from the
 *                            ExQL engine's own resolver, not from a copy of it,
 *                            so what this returns is what a query does.
 *
 * Neither route reads tenant rows, so neither is tenant-isolated (recorded in
 * tests/fixtures/route-scope-allowlist.json, like /api/exql/syntax). Registered
 * from server/index.ts after the other boot registrars and replayed by
 * tools/route-inventory.ts in that position.
 */
import type { Express, Request, Response } from "express";
import { isAuthenticated } from "../auth";
import { apiLimiter } from "../security";
import {
  EXNORM_NAME, EXNORM_VERSION, EXNORM_MODELS, EXNORM_FIELDS,
  exnormCounts, exnormFieldsOf, exnormTarget, resolveExNormField, isExNormCanonical,
} from "@shared/exnorm";
import { resolveExQLField } from "../exqlEngine";

/** Longest spelling the resolver will look at — nothing in the model is a tenth of this. */
const MAX_SPELLING = 200;

export function registerExNormRoutes(app: Express): void {
  app.get("/api/exnorm", apiLimiter, isAuthenticated, (_req: Request, res: Response) => {
    res.set("Cache-Control", "private, max-age=3600, stale-while-revalidate=86400");
    res.json({
      name: EXNORM_NAME,
      version: EXNORM_VERSION,
      counts: exnormCounts(),
      models: EXNORM_MODELS.map((m) => ({
        ...m,
        fields: exnormFieldsOf(m.id).map((x) => ({ ...x, target: exnormTarget(x) })),
      })),
      fields: EXNORM_FIELDS.map((x) => ({ ...x, target: exnormTarget(x) })),
    });
  });

  app.get("/api/exnorm/resolve", apiLimiter, isAuthenticated, (req: Request, res: Response) => {
    const raw = typeof req.query.field === "string" ? req.query.field.trim() : "";
    if (!raw) return res.status(400).json({ error: "field is required", example: "/api/exnorm/resolve?field=ip_src" });
    if (raw.length > MAX_SPELLING) return res.status(400).json({ error: `field is longer than ${MAX_SPELLING} characters` });
    const field = resolveExNormField(raw);
    // What ExQL actually executes this spelling against. A spelling the model
    // does not know may still be a legacy ExQL alias or a catalogued dotted
    // path; the engine's answer covers those too, and an unchanged spelling
    // means the engine has no column for it (a positive filter fails closed).
    const exql = resolveExQLField(raw);
    const known = exql !== raw;
    return res.json({
      input: raw,
      resolved: field !== undefined,
      knownToExQL: known,
      field: field ? { ...field, target: exnormTarget(field), canonicalSpelling: isExNormCanonical(field, raw) } : null,
      exql: known ? exql : null,
      example: field
        ? `logs last 24h | where ${isExNormCanonical(field, raw) ? field.name : field.short} = "…"`
        : null,
    });
  });
}
