/**
 * Agent tripwire API — create a tripwire and get the text to plant.
 *
 *   GET  /api/deception/tripwires   the tenant's tripwires, each with its address and snippets
 *   POST /api/deception/tripwires   create one: { name, plantedIn?, alertSeverity? }
 *
 * A tripwire is a honeypot row (server/deceptionEngine.ts serves it and raises
 * the alert), so switching one off or deleting it goes through the existing
 * /api/deception/honeypots/:id routes. What these two add is the part a generic
 * honeypot has no notion of: an unguessable address chosen by the server, and
 * the planted text that is the only place the address appears.
 *
 *   GET  /api/deception/agent-decoys   the tenant's decoy credentials, each with the lines to plant
 *   POST /api/deception/agent-decoys   create one: { name, format, plantedIn?, alertSeverity? }
 *
 * A decoy credential is a honey-token row with a generated value; these two add
 * the file it belongs in and the lines to paste there (server/agentDecoy.ts).
 *
 * Admin-only, like every route that reveals where a decoy is.
 */
import type { Express, Request, Response, NextFunction, RequestHandler } from "express";
import { z } from "zod";
import { and, desc, eq, sql } from "drizzle-orm";
import { db } from "./db";
import { isAuthenticated } from "./auth";
import { enforceTenantIsolation } from "./security";
import { requireAdmin } from "./rbac";
import { createChildLogger } from "./logger";
import { honeypots, createHoneypot, type Honeypot } from "./deceptionEngine";
import { TRIPWIRE_KIND, TRIPWIRE_RESPONSE, newTripwirePath, renderTripwireSnippets, tripwireBaseUrl } from "./agentTripwire";
import { DECOY_KIND, DECOY_FORMATS, DECOY_FORMAT_LABEL, isDecoySecret, newDecoySecret, renderDecoy, type DecoyFormat } from "./agentDecoy";

const log = createChildLogger("agent-tripwire");

const createTripwireSchema = z.object({
  name: z.string().trim().min(1).max(200),
  // Where the operator is going to plant it — shown on the alert, so whoever
  // answers it knows which document was read.
  plantedIn: z.string().trim().max(200).optional(),
  alertSeverity: z.enum(["critical", "high", "medium"]).default("critical"),
});

function requestOrigin(req: Request): string | null {
  const host = req.get("host");
  return host ? `${req.protocol}://${host}` : null;
}

function present(hp: Honeypot, origin: string | null) {
  const meta = (hp.metadata ?? {}) as Record<string, unknown>;
  const url = origin && hp.path ? `${origin}${hp.path}` : null;
  return {
    id: hp.id,
    name: hp.name,
    plantedIn: typeof meta.plantedIn === "string" ? meta.plantedIn : null,
    path: hp.path,
    url,
    isActive: hp.isActive === true,
    alertSeverity: hp.alertSeverity,
    triggerCount: hp.triggerCount ?? 0,
    lastTriggeredAt: hp.lastTriggeredAt,
    createdAt: hp.createdAt,
    // No address to build on means no snippet: a snippet with a relative path
    // would be planted and never fire.
    snippets: url ? renderTripwireSnippets(url) : [],
  };
}

function listTripwires(req: Request, res: Response): void {
  const tenantId = (req as any).tenantId as string;
  const base = tripwireBaseUrl(requestOrigin(req));
  db.select().from(honeypots)
    .where(and(eq(honeypots.tenantId, tenantId), sql`${honeypots.metadata}->>'kind' = ${TRIPWIRE_KIND}`))
    .orderBy(desc(honeypots.createdAt))
    .then((rows: Honeypot[]) => {
      res.json({ baseUrl: base.origin, baseUrlFrom: base.from, tripwires: rows.map((hp) => present(hp, base.origin)) });
    })
    .catch((err: any) => {
      log.error(`GET /tripwires error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ message: "Internal server error" });
    });
}

function createTripwire(req: Request, res: Response): void {
  const parsed = createTripwireSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ message: "Validation error", errors: parsed.error.issues });
    return;
  }
  const tenantId = (req as any).tenantId as string;
  const userId = (req as any).user?.id || (req as any).user?.claims?.sub;
  const base = tripwireBaseUrl(requestOrigin(req));
  if (!base.origin) {
    res.status(409).json({ message: "This server does not know its own address. Set PUBLIC_BASE_URL so a planted tripwire has an address that reaches it." });
    return;
  }
  const { name, plantedIn, alertSeverity } = parsed.data;
  createHoneypot({
    tenantId,
    createdBy: userId,
    name,
    description: plantedIn ? `Agent tripwire planted in ${plantedIn}` : "Agent tripwire",
    honeypotType: "http_endpoint",
    path: newTripwirePath(),
    alertSeverity,
    responseTemplate: TRIPWIRE_RESPONSE,
    metadata: { kind: TRIPWIRE_KIND, ...(plantedIn ? { plantedIn } : {}) },
    activeContentApproved: false,
  })
    .then((hp) => {
      res.status(201).json({ baseUrl: base.origin, baseUrlFrom: base.from, tripwire: present(hp, base.origin) });
    })
    .catch((err: any) => {
      if (err?.code === "HONEYPOT_PATH_TAKEN") { res.status(409).json({ message: err.message }); return; }
      log.error(`POST /tripwires error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ message: "Internal server error" });
    });
}

const createDecoySchema = z.object({
  name: z.string().trim().min(1).max(200),
  format: z.enum(DECOY_FORMATS),
  // Which file on which machine — shown on the alert, so whoever answers it
  // knows which host's secrets were read.
  plantedIn: z.string().trim().max(200).optional(),
  alertSeverity: z.enum(["critical", "high", "medium"]).default("critical"),
});

function presentDecoy(hp: Honeypot) {
  const meta = (hp.metadata ?? {}) as Record<string, unknown>;
  const format = (DECOY_FORMATS as readonly string[]).includes(String(meta.format)) ? (meta.format as DecoyFormat) : null;
  const secret = typeof hp.tokenValue === "string" ? hp.tokenValue : "";
  return {
    id: hp.id,
    name: hp.name,
    format,
    formatLabel: format ? DECOY_FORMAT_LABEL[format] : null,
    plantedIn: typeof meta.plantedIn === "string" ? meta.plantedIn : null,
    isActive: hp.isActive === true,
    alertSeverity: hp.alertSeverity,
    triggerCount: hp.triggerCount ?? 0,
    lastTriggeredAt: hp.lastTriggeredAt,
    createdAt: hp.createdAt,
    plant: format && isDecoySecret(secret) ? renderDecoy(format, secret) : null,
  };
}

function listDecoys(req: Request, res: Response): void {
  const tenantId = (req as any).tenantId as string;
  db.select().from(honeypots)
    .where(and(eq(honeypots.tenantId, tenantId), eq(honeypots.honeypotType, "honey_token"), sql`${honeypots.metadata}->>'kind' = ${DECOY_KIND}`))
    .orderBy(desc(honeypots.createdAt))
    .then((rows: Honeypot[]) => { res.json({ formats: DECOY_FORMATS.map((f) => ({ id: f, label: DECOY_FORMAT_LABEL[f] })), decoys: rows.map(presentDecoy) }); })
    .catch((err: any) => {
      log.error(`GET /agent-decoys error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ message: "Internal server error" });
    });
}

function createDecoy(req: Request, res: Response): void {
  const parsed = createDecoySchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ message: "Validation error", errors: parsed.error.issues });
    return;
  }
  const tenantId = (req as any).tenantId as string;
  const userId = (req as any).user?.id || (req as any).user?.claims?.sub;
  const { name, format, plantedIn, alertSeverity } = parsed.data;
  createHoneypot({
    tenantId,
    createdBy: userId,
    name,
    description: plantedIn ? `Decoy credential planted in ${plantedIn}` : "Decoy credential",
    honeypotType: "honey_token",
    tokenValue: newDecoySecret(format),
    alertSeverity,
    metadata: { kind: DECOY_KIND, format, ...(plantedIn ? { plantedIn } : {}) },
  })
    .then((hp) => { res.status(201).json({ decoy: presentDecoy(hp) }); })
    .catch((err: any) => {
      log.error(`POST /agent-decoys error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ message: "Internal server error" });
    });
}

/** The shared guards are async; a rejection from one goes to Express's error
 *  handler instead of becoming an unhandled promise. */
const guard = (fn: (req: Request, res: Response, next: NextFunction) => unknown): RequestHandler =>
  (req, res, next) => { Promise.resolve(fn(req, res, next)).catch(next); };

export function registerAgentTripwireRoutes(app: Express): void {
  app.get("/api/deception/tripwires", guard(isAuthenticated), guard(requireAdmin), guard(enforceTenantIsolation), listTripwires);
  app.post("/api/deception/tripwires", guard(isAuthenticated), guard(requireAdmin), guard(enforceTenantIsolation), createTripwire);
  app.get("/api/deception/agent-decoys", guard(isAuthenticated), guard(requireAdmin), guard(enforceTenantIsolation), listDecoys);
  app.post("/api/deception/agent-decoys", guard(isAuthenticated), guard(requireAdmin), guard(enforceTenantIsolation), createDecoy);
}
