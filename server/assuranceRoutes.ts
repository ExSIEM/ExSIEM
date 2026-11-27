/**
 * Assurance API — the read-only answers to "can I trust what this SIEM holds?"
 *
 *   GET /api/assurance/ledger?hours=24&limit=200
 *       What came in per source, what was stored, and where the rest went
 *       (server/ingestLedger.ts). The scope is the request's own tenant, the
 *       aggregated set of a parent tenant, or every tenant for the superadmin.
 *       `refused` lists, by sender, what syslog turned away before the gate
 *       (over its rate, oversized, an untrusted address, shed with no journal);
 *       `node` carries the counters with nobody to file them under.
 *
 *   GET /api/assurance/source-clocks?wrong=1
 *       Sources whose event times disagree with when their events arrive, and
 *       the correction that would line each up (server/sourceClock.ts).
 *
 *   POST /api/assurance/source-clocks/correction  { source, apply }   (admin)
 *       Apply the correction a source's current reading gives to its event
 *       times from now on, or stop. The time the source gave is kept.
 *
 *   GET /api/correlation-rules/:id/why-not?eventId=…
 *       Why this rule did, or did not, fire on this stored event: the first
 *       gate that refused it, with the values involved (server/whyNot.ts).
 *
 *   GET /api/correlation-rules/:id/retro
 *       What the rule would have done over the past two weeks — replayed
 *       automatically when it was created, enabled or changed (server/ruleRetro.ts).
 *
 *   GET /api/assurance/alert-seals/:alertId
 *       Whether the record of what an alert said at creation is intact and
 *       signed, and which evidence fields have changed since (server/alertSeal.ts).
 *   GET /api/assurance/alert-seals
 *       The tenant's whole chain of seals, verified end to end. Admin.
 */
import type { Express, Request, Response, NextFunction, RequestHandler } from "express";
import { isAuthenticated } from "./auth";
import { enforceTenantIsolation } from "./security";
import { requireAdmin, effectiveRoleFor } from "./rbac";
import { createChildLogger } from "./logger";
import { scopeTenantIds, tenantNamesFor } from "./tenantScope";
import { readIngestLedger, readIngestRefusals, getIngestLedgerStats } from "./ingestLedger";
import { getClusterStats } from "./cluster";
import { readSourceClocks, setSourceClockCorrection } from "./sourceClock";
import { auditLog } from "./logger";
import { explainWhyNot } from "./whyNot";
import { readRuleRetro } from "./ruleRetro";
import { verifyAlertSeal, verifyAlertChain, getAlertSealStats } from "./alertSeal";

const log = createChildLogger("assurance");

function getLedger(req: Request, res: Response): void {
  const scope = scopeTenantIds(req);                       // null: every tenant (superadmin all-tenants view)
  readIngestLedger(scope, req.query.hours, req.query.limit)
    .then(async (out) => {
      const names = await tenantNamesFor([...new Set(out.sources.map((s) => s.tenantId))]).catch(() => new Map<string, string>());
      const fleet = getClusterStats();
      // Turned away before the gate, by sender. Those filed under no tenant are the node's: for the all-tenant scope and for a superadmin.
      const refused = await readIngestRefusals(scope, out.hours, 100, effectiveRoleFor(req) === "superadmin").catch(() => null);
      res.json({
        ...out,
        refused,
        sources: out.sources.map((s) => ({ ...s, tenantName: names.get(s.tenantId) })),
        // Node-wide, since this node started: not per tenant, and not in the rows above.
        node: {
          writerDropped: fleet.totalDropped,
          spoolRefusedDiskFull: fleet.spoolDroppedDiskFull,
          spoolBytesWaiting: fleet.spoolBytes,
          listenersDown: fleet.nodeHealth.listenersDown,
          ledger: getIngestLedgerStats(),
        },
      });
    })
    .catch((err: any) => {
      log.error(`GET /assurance/ledger error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ message: "Internal server error" });
    });
}

const ID = /^[A-Za-z0-9_-]{6,80}$/;
const fail = (res: Response, what: string) => (err: any) => {
  log.error(`${what} error: ${err?.message ?? String(err)}`, { stack: err?.stack });
  res.status(500).json({ message: "Internal server error" });
};

function getSourceClocks(req: Request, res: Response): void {
  readSourceClocks(scopeTenantIds(req), req.query.wrong === "1" || req.query.wrong === "true")
    .then(async (sources) => {
      const names = await tenantNamesFor([...new Set(sources.map((s) => s.tenantId))]).catch(() => new Map<string, string>());
      res.json({ sources: sources.map((s) => ({ ...s, tenantName: names.get(s.tenantId) })), wrong: sources.filter((s) => s.kind === "ahead" || s.kind === "timezone" || s.kind === "behind").length });
    })
    .catch(fail(res, "GET /assurance/source-clocks"));
}

/** Apply the correction a source's current reading gives, or stop applying one. The amount is the measured one, never the caller's. */
function postClockCorrection(req: Request, res: Response): void {
  const tenantId = (req as any).tenantId as string;
  const source = typeof req.body?.source === "string" ? req.body.source.trim() : "";
  const apply = req.body?.apply;
  if (!source || source.length > 512) { res.status(400).json({ message: "source is required: the name of a source on the clocks card" }); return; }
  if (typeof apply !== "boolean") { res.status(400).json({ message: "apply is required: true to apply the measured correction, false to stop" }); return; }
  const user = (req as any).user;
  setSourceClockCorrection(tenantId, source, apply, String(user?.email ?? user?.id ?? "unknown"))
    .then((out) => {
      if (!out.ok) { res.status(409).json({ message: out.reason }); return; }
      auditLog("source_clock_correction", { tenantId, source, apply, seconds: out.seconds }, user, req);
      res.json({ source, applied: out.seconds });
    })
    .catch(fail(res, "POST /assurance/source-clocks/correction"));
}

function getWhyNot(req: Request, res: Response): void {
  const tenantId = (req as any).tenantId as string;
  const ruleId = String(req.params.id ?? ""), eventId = String(req.query.eventId ?? "");
  if (!ID.test(ruleId)) { res.status(400).json({ message: "Not a rule id" }); return; }
  if (!ID.test(eventId)) { res.status(400).json({ message: "eventId is required: the id of a stored event" }); return; }
  explainWhyNot(tenantId, ruleId, eventId)
    .then((out) => { if (!out) res.status(404).json({ message: "Rule or event not found" }); else res.json(out); })
    .catch((err: any) => {
      if (/no conditions|cannot be compiled|Unsafe|regex/i.test(String(err?.message ?? ""))) { res.status(400).json({ message: "Rule cannot be evaluated", error: String(err.message).slice(0, 300) }); return; }
      fail(res, "GET /correlation-rules/:id/why-not")(err);
    });
}

function getRetro(req: Request, res: Response): void {
  const tenantId = (req as any).tenantId as string;
  const ruleId = String(req.params.id ?? "");
  if (!ID.test(ruleId)) { res.status(400).json({ message: "Not a rule id" }); return; }
  readRuleRetro(tenantId, ruleId).then((out) => res.json(out)).catch(fail(res, "GET /correlation-rules/:id/retro"));
}

function getAlertSeal(req: Request, res: Response): void {
  const tenantId = (req as any).tenantId as string;
  const alertId = String(req.params.alertId ?? "");
  if (!ID.test(alertId)) { res.status(400).json({ message: "Not an alert id" }); return; }
  verifyAlertSeal(tenantId, alertId)
    .then((out) => { if (!out) res.status(404).json({ message: "Alert not found" }); else res.json(out); })
    .catch(fail(res, "GET /assurance/alert-seals/:alertId"));
}

function getAlertChain(req: Request, res: Response): void {
  const tenantId = (req as any).tenantId as string;
  verifyAlertChain(tenantId).then((out) => res.json({ ...out, sealer: getAlertSealStats() })).catch(fail(res, "GET /assurance/alert-seals"));
}

const guard = (fn: (req: Request, res: Response, next: NextFunction) => unknown): RequestHandler =>
  (req, res, next) => { Promise.resolve(fn(req, res, next)).catch(next); };

export function registerAssuranceRoutes(app: Express): void {
  app.get("/api/assurance/ledger", guard(isAuthenticated), guard(enforceTenantIsolation), getLedger);
  app.get("/api/assurance/source-clocks", guard(isAuthenticated), guard(enforceTenantIsolation), getSourceClocks);
  app.post("/api/assurance/source-clocks/correction", guard(isAuthenticated), guard(requireAdmin), guard(enforceTenantIsolation), postClockCorrection);
  app.get("/api/correlation-rules/:id/why-not", guard(isAuthenticated), guard(enforceTenantIsolation), getWhyNot);
  app.get("/api/correlation-rules/:id/retro", guard(isAuthenticated), guard(enforceTenantIsolation), getRetro);
  app.get("/api/assurance/alert-seals", guard(isAuthenticated), guard(requireAdmin), guard(enforceTenantIsolation), getAlertChain);
  app.get("/api/assurance/alert-seals/:alertId", guard(isAuthenticated), guard(enforceTenantIsolation), getAlertSeal);
}
