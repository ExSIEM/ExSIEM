/**
 * ExSIEM SOC Operations API v1.0
 *
 * API-first endpoints for SOC automation:
 *   - Bulk alert operations (acknowledge, close, escalate)
 *   - Bulk offense operations (update status, assign, merge)
 *   - Direct response actions (block IP, isolate host, quarantine)
 *   - Log ingestion REST API (JSON + batch)
 *   - Engine & pipeline stats
 *   - IOC bulk import/export
 *
 * Designed for: curl, Python scripts, Ansible, Terraform, SOAR tools,
 * custom integrations, CI/CD pipelines, and SOC automation platforms.
 *
 * #StumpIndustriesLLC;)
 */

import { Router, Request, Response } from "express";
import { db } from "../db";
import { notifyOffenseAssigned } from "../userNotifications";
import {
  alerts, offenses, iocEntries, securityLogs, networkAssets,
  uebaUserProfiles, uebaAnomalies, tenants, users,
} from "@shared/schema";
import { eq, and, or, desc, sql, ilike, inArray, gte } from "drizzle-orm";
import { isAuthenticated } from "../auth";
import { enforceTenantIsolation, apiLimiter, auditLog, SecurityEvents, requestTenantId } from "../security";
import { batchLogWriter } from "../batchLogWriter";
import { parseLogLine } from "../logParsers";
import { gateLog, countsTowardDetection, recordScoreText } from "../logGate";
import { normalizeLog } from "../logNormalizer";
import { pushedLogRow, gatedPushedRow, scalarText } from "../lib/pushIngestRow";
import { getPipelineStats } from "../realtimePipeline";
import { createChildLogger } from "../logger";
import { roleAtLeast, requireAnalyst, requireContentDev, requireAdmin, requireSuperAdmin } from "../rbac";
import { requireScope } from "../apiKeyService";
import { invalidateIocList } from "../iocListCache";

const router = Router();
const log = createChildLogger("soc-api");

// iocEntries.threatLevel is a Drizzle enum (no DB CHECK), so the import paths must
// whitelist it at runtime — a non-string value throws inside the batch INSERT
// (whole-batch 500), an off-enum string persists as garbage. Shared by both the
// bulk and quick IOC import handlers.
const IOC_LEVELS = new Set(["low", "medium", "high", "critical"]);
const IOC_TYPES = new Set(["IP", "Domain", "URL", "Hash", "Email", "Registry", "File"]);

// Normalize an IOC value for STORAGE so the live matcher can actually match it.
// A Domain IOC copy-pasted from a threat report routinely carries a leading "*."
// (a whole-zone wildcard convention) or a trailing "." (FQDN root). Stored verbatim,
// "*.evil.com" / "evil.com." never string-equals a log host: the live matcher
// (realtimePipeline.matchDomainIocs / buildIocCache) only lowercases the cache key —
// it does NOT strip these — so the imported known-bad zone silently NEVER fires and
// its detection_count never moves. Mirror the sibling ingest paths that already strip
// them for exactly this reason (mispService.mispAttributeToIoc, storage.createIocEntry,
// POST /api/ioc); the matcher then covers the whole zone including subdomains. Domain
// only — a URL value is a full URL matched differently and a hash is char-significant.
export function normalizeIocValueForStorage(type: string, rawValue: string): string {
  const v = String(rawValue).trim();
  return type === "Domain" ? v.replace(/^\*\./, "").replace(/\.$/, "") : v;
}

// Build the validated ioc_entries rows for POST /iocs/bulk/import. Pure — exported for
// tests/ioc-bulk-import-domain-normalize.test.ts (which proves a wildcard-zone import
// actually matches a subdomain log after this normalization, and fails on revert).
export function buildBulkIocRows(iocs: any[], tenantId: string): any[] {
  return iocs
    .filter((ioc: any) => ioc && typeof ioc === "object" && typeof ioc.value === "string" && IOC_TYPES.has(ioc.type))
    .map((ioc: any) => ({
      tenantId,
      value: normalizeIocValueForStorage(ioc.type, ioc.value).slice(0, 2048),
      type: ioc.type,
      threatLevel: IOC_LEVELS.has(ioc.threatLevel) ? ioc.threatLevel : "medium",
      source: typeof ioc.source === "string" ? ioc.source.slice(0, 255) : "bulk-import",
      isActive: true,
      description: typeof ioc.description === "string" ? ioc.description : undefined,
      tags: Array.isArray(ioc.tags) ? ioc.tags.filter((t: any) => typeof t === "string") : undefined,
    }))
    .filter((r: any) => r.value.length > 0);
}

// Apply rate limiting to all SOC operation routes
router.use(apiLimiter);

// ══════════════════════════════════════════════════════════════════════════════
// BULK ALERT OPERATIONS
// ══════════════════════════════════════════════════════════════════════════════




// ══════════════════════════════════════════════════════════════════════════════
// BULK OFFENSE OPERATIONS
// ══════════════════════════════════════════════════════════════════════════════

// Bulk update offense status
router.post("/offenses/bulk/update", isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const { offenseIds, status, assignedTo, severity } = req.body;

    if (!offenseIds || !Array.isArray(offenseIds)) return res.status(400).json({ error: "offenseIds array required" });
    if (offenseIds.length > 1000) return res.status(400).json({ error: "Max 1000 offenses per request" });

    const VALID_STATUSES = ["open", "closed", "investigating", "escalated"];
    // offenses.severity enum is critical/high/medium/low — NOT the alert-only
    // "informational". Accepting it here persisted an off-enum value that no severity
    // dashboard bucket or ?severity= filter matches, and SmartScore's severityWeights
    // lookup returns undefined → defaults 0.5, suppressing the offense's risk score.
    const VALID_SEVERITIES = ["critical", "high", "medium", "low"];
    if (status && !VALID_STATUSES.includes(status)) return res.status(400).json({ error: "Invalid status" });
    if (severity && !VALID_SEVERITIES.includes(severity)) return res.status(400).json({ error: "Invalid severity" });

    const updates: any = { lastUpdated: new Date() };
    // `escalated` is accepted here but is NOT a member of the offenses.status enum
    // (open/investigating/resolved/closed/false_positive), so persisting it left
    // the offense uncounted by every ('open','investigating') dashboard/metric
    // bucket. Normalize to the canonical active status; escalation urgency is
    // carried by severity, not this column.
    if (status) {
      const canonical = status === "escalated" ? "investigating" : status;
      updates.status = canonical;
      // Maintain resolvedAt like every other status write path — MTTR keys on its
      // presence, not on status. Closing without setting it drops the MTTR sample;
      // reopening (resolved→active) without clearing it leaves a phantom sample.
      // COALESCE(resolved_at, now()) PER ROW so a bulk resolved→closed preserves
      // each offense's FIRST resolution time — MTTR = resolvedAt − createdAt
      // measures time to resolve, and overwriting it on close inflates the sample.
      updates.resolvedAt = (canonical === "resolved" || canonical === "closed")
        ? sql`COALESCE(${offenses.resolvedAt}, now())`
        : null;
    }
    if (severity) updates.severity = severity;
    if (assignedTo) {
      // Validate the assignee is a real user in the CALLER's tenant. offenses
      // .assignedTo is a bare users.id FK with no tenant component, so without
      // this an analyst could assign an offense to another tenant's user (an
      // integrity/attribution corruption). Mirrors caseRoutes' validateCaseFks.
      const assignee = String(assignedTo);
      const usr = await db.select({ id: users.id }).from(users)
        .where(and(eq(users.id, assignee), eq(users.tenantId, tenantId))).limit(1);
      if (!usr.length) return res.status(400).json({ error: "assignedTo does not reference a valid user in this tenant" });
      updates.assignedTo = assignee;
    }

    // Terminal-state guard: a closed / false_positive offense is frozen (mirrors the
    // single-item PATCH, server/routes/offenseStatusTransition.ts). No bulk write
    // reaches one — not a status change, and not a severity or owner change either:
    // the guard used to apply only when `status` was sent, so a bulk Assign over a
    // selection that included closed offenses re-owned them, and a re-sent
    // "closed" let severity and assignee ride along. Re-closing a closed row is a
    // no-op, so excluding it loses nothing.
    const statusGuard = sql`${offenses.status} NOT IN ('closed','false_positive')`;
    // Who owned each target BEFORE the write, so afterwards only a NEW owner
    // hears about it (server/userNotifications.ts) — not one restated, and
    // not the actor assigning the page to themselves.
    const owners = updates.assignedTo
      ? await db.select({ id: offenses.id, title: offenses.title, assignedTo: offenses.assignedTo }).from(offenses)
          .where(and(eq(offenses.tenantId, tenantId), inArray(offenses.id, offenseIds)))
      : [];
    const changed = await db.update(offenses).set(updates)
      .where(and(eq(offenses.tenantId, tenantId), inArray(offenses.id, offenseIds), statusGuard))
      .returning({ id: offenses.id });
    if (owners.length) {
      const changedIds = new Set(changed.map((r: { id: string }) => r.id));
      const actorId = (req as any).user?.id ?? (req as any).user?.claims?.sub ?? null;
      for (const o of owners) {
        if (changedIds.has(o.id)) await notifyOffenseAssigned({ tenantId, id: o.id, title: o.title, assigneeId: updates.assignedTo, previousAssigneeId: o.assignedTo, actorId });
      }
    }

    // Report the ACTUAL rows changed — statusGuard skips rows already terminal,
    // so offenseIds.length overstated the result.
    // `changes` echoes what was written. resolvedAt is a SQL expression (COALESCE per
    // row), not a value: echoing it made res.json throw on a circular drizzle object,
    // so every bulk close/resolve committed and then answered 500 "Bulk update failed".
    const { resolvedAt: _resolvedAtExpr, ...written } = updates;
    res.json({ success: true, updated: changed.length, changes: written });
  } catch (error: any) {
    log.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Bulk update failed" });
  }
});


// ══════════════════════════════════════════════════════════════════════════════
// DIRECT RESPONSE ACTIONS (no AI needed)
// ══════════════════════════════════════════════════════════════════════════════

// Block IP — adds to IOC blocklist
router.post("/response/block-ip", isAuthenticated, requireScope("respond:actions"), requireAnalyst, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const { ip, reason, duration, source } = req.body;

    if (!ip) return res.status(400).json({ error: "ip required" });

    // Idempotent block: ioc_entries has a UNIQUE (tenant_id, type, value)
    // constraint, so re-blocking an already-blocked IP (a playbook re-firing,
    // an analyst clicking twice) previously threw a duplicate-key error and
    // 500'd. Upsert instead — reactivate/refresh the existing indicator.
    const [ioc] = await db.insert(iocEntries).values({
      tenantId, value: ip, type: "IP",
      threatLevel: "high", source: source || "soc-api",
      isActive: true,
      description: `Blocked via API: ${reason || "manual block"}`,
    } as any).onConflictDoUpdate({
      target: [iocEntries.tenantId, iocEntries.type, iocEntries.value],
      set: {
        isActive: true,
        threatLevel: "high",
        lastSeen: new Date(),
        source: source || "soc-api",
        description: `Blocked via API: ${reason || "manual block"}`,
      } as any,
    }).returning();
    invalidateIocList(tenantId);

    // Also create containment alert
    await db.insert(alerts).values({
      tenantId, title: `IP Blocked: ${ip}`,
      description: `IP ${ip} blocked via SOC API. Reason: ${reason || "manual"}`,
      severity: "high", status: "new", category: "other",
    } as any);

    // Enforce for real. Writing an IOC row and an alert records the INTENT to
    // block; it does not block anything. This endpoint used to stop there and
    // return {success:true, blockedAt:<now>} — a field name that asserts the
    // block happened — so an analyst believed a hostile address was blocked at
    // the perimeter when nothing had been told to drop it.
    const { dispatchContainment } = await import("../containmentDispatch");
    const outcome = await dispatchContainment(tenantId, "block_ip", ip, {
      reason: reason || "SOC API manual block",
      requestedBy: (req.user as any)?.claims?.sub ?? null,
    });

    log.info("IP block requested via API", { tenantId, ip, reason, effected: outcome.effected, via: outcome.via });
    // The indicator is recorded either way (it is real local intelligence), but
    // `enforced` tells the caller whether anything actually drops the traffic.
    res.status(outcome.effected ? 200 : 502).json({
      success: outcome.effected,
      enforced: outcome.effected,
      via: outcome.via,
      detail: outcome.detail,
      iocId: ioc.id,
      ip,
      indicatorRecorded: true,
      ...(outcome.effected ? { blockedAt: new Date() } : {}),
    });
  } catch (error: any) {
    log.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Block failed" });
  }
});

// Unblock IP — lifts the real perimeter block, then deactivates the IOC
router.post("/response/unblock-ip", isAuthenticated, requireScope("respond:actions"), requireAnalyst, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const { ip, reason } = req.body;
    if (!ip) return res.status(400).json({ error: "ip required" });

    // Deactivate the local indicator. This is real intelligence bookkeeping, but
    // — exactly as writing the IOC row does not BLOCK anything — flipping it to
    // inactive does not UNBLOCK anything. block-ip installs a rule on the
    // perimeter firewall (dispatchContainment → dispatchFirewallBlock); until
    // this endpoint told the firewall to remove it, the address stayed
    // blackholed at the edge while this route returned {success:true,
    // unblockedAt:<now>} — a field name asserting a lift that never happened,
    // the same false-assurance class as block-ip's before it was hardened.
    await db.update(iocEntries)
      .set({ isActive: false } as any)
      .where(and(eq(iocEntries.tenantId, tenantId), eq(iocEntries.value, ip), eq(iocEntries.type, "IP" as any)));
    invalidateIocList(tenantId);

    // Actually lift it. The unblock path unregisters the PAN-OS DAG entry /
    // removes the FortiGate address-group member / drops the OPNsense alias, each
    // with read-back verification, and reports effected:true only on device
    // acknowledgement (including "was not a member — already unblocked").
    const { dispatchFirewallBlock } = await import("../firewallConnectors");
    const outcome = await dispatchFirewallBlock(tenantId, ip, {
      unblock: true,
      reason: reason || "SOC API manual unblock",
      requestedBy: (req.user as any)?.claims?.sub ?? null,
    });

    log.info("IP unblock requested via API", { tenantId, ip, effected: outcome.effected, via: outcome.method });
    // The indicator is deactivated either way, but `enforced` tells the caller
    // whether the perimeter rule was actually removed — a stale block that is
    // still dropping traffic must never read as one that was lifted.
    res.status(outcome.effected ? 200 : 502).json({
      success: outcome.effected,
      enforced: outcome.effected,
      via: outcome.method,
      detail: outcome.detail,
      ip,
      indicatorDeactivated: true,
      ...(outcome.effected ? { unblockedAt: new Date() } : {}),
    });
  } catch (error: any) {
    log.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Unblock failed" });
  }
});

// Isolate host — creates containment alert + marks asset
router.post("/response/isolate-host", isAuthenticated, requireScope("respond:actions"), requireAnalyst, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const { hostname, ip, reason } = req.body;
    if (!hostname && !ip) return res.status(400).json({ error: "hostname or ip required" });

    await db.insert(alerts).values({
      tenantId, title: `Host Isolation: ${hostname || ip}`,
      description: `Isolation requested via SOC API. Target: ${hostname || ip}. Reason: ${reason || "manual isolation"}`,
      severity: "critical", status: "new", category: "intrusion",
    } as any);

    // Actually isolate. This used to insert an alert saying isolation was
    // "requested" and then return {success:true, isolatedAt:<now>} — the field
    // name claims the host is contained while it stayed on the network, which is
    // the single most dangerous false assurance a SIEM can give during an
    // incident.
    const target = hostname || ip;
    const { dispatchContainment } = await import("../containmentDispatch");
    const outcome = await dispatchContainment(tenantId, "isolate_host", target, {
      reason: reason || "SOC API manual isolation",
      requestedBy: (req.user as any)?.claims?.sub ?? null,
    });

    log.info("Host isolation requested", { tenantId, hostname, ip, reason, effected: outcome.effected, via: outcome.via });
    res.status(outcome.effected ? 200 : 502).json({
      success: outcome.effected,
      isolated: outcome.effected,
      via: outcome.via,
      detail: outcome.effected
        ? outcome.detail
        : `NOT ISOLATED — ${outcome.detail}. The host remains on the network; an alert was raised for manual action.`,
      target,
      ...(outcome.effected ? { isolatedAt: new Date() } : {}),
    });
  } catch (error: any) {
    log.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Isolation failed" });
  }
});

// Watch user — flags for enhanced BLADE monitoring
router.post("/response/watch-user", isAuthenticated, requireScope("respond:actions"), requireAnalyst, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const userId = (req.user as any)?.claims?.sub;
    const { username, reason } = req.body;
    if (!username) return res.status(400).json({ error: "username required" });
    const safeReason = reason ? String(reason).slice(0, 500) : "SOC API";

    const [profile] = await db.select().from(uebaUserProfiles)
      .where(and(eq(uebaUserProfiles.tenantId, tenantId), eq(uebaUserProfiles.username, username)));

    if (profile) {
      await db.update(uebaUserProfiles).set({
        isWatched: true, watchReason: safeReason,
        watchedBy: userId, watchedAt: new Date(), updatedAt: new Date(),
      }).where(and(eq(uebaUserProfiles.id, profile.id), eq(uebaUserProfiles.tenantId, tenantId)));
    } else {
      await db.insert(uebaUserProfiles).values({
        tenantId, username, riskScore: 0, riskLevel: "low",
        isWatched: true, watchReason: reason || "SOC API",
        watchedBy: userId, watchedAt: new Date(),
      } as any);
    }

    log.info("User watch set", { tenantId, username, reason });
    res.json({ success: true, username, watched: true });
  } catch (error: any) {
    log.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Watch failed" });
  }
});

// Unwatch user
router.post("/response/unwatch-user", isAuthenticated, requireScope("respond:actions"), requireAnalyst, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const { username } = req.body;
    if (!username) return res.status(400).json({ error: "username required" });

    await db.update(uebaUserProfiles).set({ isWatched: false, watchReason: null, watchedBy: null, watchedAt: null } as any)
      .where(and(eq(uebaUserProfiles.tenantId, tenantId), eq(uebaUserProfiles.username, username)));

    res.json({ success: true, username, watched: false });
  } catch (error: any) {
    log.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Unwatch failed" });
  }
});

// ══════════════════════════════════════════════════════════════════════════════
// LOG INGESTION REST API
// ══════════════════════════════════════════════════════════════════════════════


// Ingest batch of log lines — gate-filtered
router.post("/logs/ingest/batch", isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const { logs } = req.body;

    if (!Array.isArray(logs)) return res.status(400).json({ error: "logs array required" });
    if (logs.length > 10000) return res.status(400).json({ error: "Max 10,000 logs per batch" });

    // Ingest D2 (docs/EXNORM.md): an entry is the same structured record the
    // generic route takes, and it goes down the same path — pushedLogRow (the
    // ExNorm normalizer reads it: nested ECS objects, every declared spelling,
    // an epoch-seconds timestamp, the parsers' level vocabulary), the gate on
    // its text, and gatedPushedRow's merge (the record's value wins the typed
    // columns, the parser fills what it left empty, the two documents merge
    // leaf by leaf). This handler used to read three spellings of the source
    // address by hand, grade `high` as error on a table of its own, store an
    // ECS `source` object in the source column and let a malformed timestamp
    // reach the insert as an Invalid Date.
    const now = new Date();

    // Gate all entries in parallel (AI batch window groups them efficiently)
    const results = await Promise.all(logs.map(async (entry: any) => {
      const obj: Record<string, unknown> = entry !== null && typeof entry === "object" && !Array.isArray(entry) ? entry : {};
      // `raw` is the line the gate parses, and the message when the entry gave only `raw`.
      const raw = scalarText(obj.raw) ?? scalarText(obj.message) ?? "";
      if (!raw) return 'skip';
      const rec = { ...obj, message: raw };
      const row = pushedLogRow(rec, normalizeLog(rec), { now, sourceName: "api-batch", defaultCategory: "general" });
      // counted: a second failed login is not a duplicate of the first (dedupKeyFor).
      // This route has no per-event id, so the record's own serialised form is its identity.
      const gate = await gateLog(raw, row.source, row.level, row.category, tenantId,
        { identity: JSON.stringify(obj).slice(0, 4000), counted: countsTowardDetection(row.category, row.action ?? undefined), scoreText: recordScoreText(obj) });
      if (gate.action === 'drop') return 'drop';
      const gated = gatedPushedRow(row, gate);
      const rp = { ...obj, parserUsed: gate.parserUsed, gateReason: gate.reason, ...(gate.parsedFields.source && gate.parsedFields.source !== row.source ? { parsedSource: gate.parsedFields.source } : {}), originalMessage: (gate.message && raw && gate.message !== raw) ? raw : undefined };
      const stored = batchLogWriter.enqueue({
        tenantId,
        source:        row.source,
        timestamp:     row.timestamp,
        ...gated,
        rawPayload:    rp,
        normalizedPayload: {
          ...gated.normalizedPayload,
          // Legacy flat hostname/application keys kept for existing readers.
          hostname:    gate.parsedFields.hostname ?? scalarText(obj.hostname),
          application: gate.parsedFields.application ?? scalarText(obj.application),
        },
      } as any);
      // Honor the writer's backpressure signal: enqueue() returns false when the
      // ingest lane is saturated AND the durable spool is off (default) — the event
      // was NOT held. Report it as dropped (not accepted) so the shipper
      // (Fluentbit/Bindplane/OTLP) retries instead of being told the batch fully
      // succeeded and silently losing the events. Matches routes.ts / productionSiem
      // / syslogServer, which all honor this signal. Writes are idempotent by id
      // (ON CONFLICT), so a retry re-delivers without duplicating.
      return stored ? 'store' : 'writer_drop';
    }));

    // Single-pass tally — was two filter().length passes over the same
    // results array on the batch-ingest hot path (called per Bindplane
    // / Fluentbit flush, can be hundreds of entries per request).
    let accepted = 0, dropped = 0;
    for (const r of results) {
      if (r === 'store') accepted++;
      else if (r === 'drop' || r === 'writer_drop') dropped++;
    }
    res.json({ success: true, accepted, dropped, total: logs.length });
  } catch (error: any) {
    log.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Batch ingest failed" });
  }
});

// ══════════════════════════════════════════════════════════════════════════════
// IOC BULK OPERATIONS
// ══════════════════════════════════════════════════════════════════════════════

// Bulk import IOCs
router.post("/iocs/bulk/import", isAuthenticated, requireContentDev, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const { iocs } = req.body;

    if (!Array.isArray(iocs)) return res.status(400).json({ error: "iocs array required" });
    if (iocs.length > 50000) return res.status(400).json({ error: "Max 50,000 IOCs per batch" });

    // Filter valid entries and build rows. Guard each element:
    //  - a null/primitive array element would throw TypeError on `.value`,
    //    caught only by the outer handler → HTTP 500 losing the WHOLE batch;
    //  - `type` has no DB CHECK constraint (the Drizzle enum is compile-time
    //    only), so an untrusted value could store garbage/`__proto__` types that
    //    never match correlation — validate it against the real enum;
    //  - coerce `value` to a trimmed non-empty string.
    // threatLevel/type are Drizzle enums with no DB CHECK, so buildBulkIocRows
    // whitelists them at runtime (a non-string threatLevel would otherwise throw
    // inside the batch INSERT → whole-batch 500; an off-enum string persists as
    // garbage). It ALSO normalizes Domain values (strips a leading "*." wildcard /
    // trailing "." root) so a bulk-imported zone like "*.evil.com" actually matches
    // a subdomain log in the live matcher instead of being stored verbatim and
    // silently never firing — matching the mispService/storage/POST-/api/ioc paths.
    const validRows = buildBulkIocRows(iocs, tenantId);

    // Insert in batches of 1000 to stay within PG parameter limits
    const CHUNK = 1000;
    let imported = 0;
    for (let i = 0; i < validRows.length; i += CHUNK) {
      const chunk = validRows.slice(i, i + CHUNK);
      const result = await db.insert(iocEntries).values(chunk).onConflictDoNothing();
      imported += Number((result as any).rowCount ?? chunk.length);
    }
    invalidateIocList(tenantId);

    log.info("Bulk IOC import", { tenantId, imported, total: iocs.length });
    res.json({ success: true, imported, skipped: iocs.length - imported });
  } catch (error: any) {
    log.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Bulk import failed" });
  }
});

// Export all active IOCs
router.get("/iocs/export", isAuthenticated, requireScope("read:ioc"), enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const format = req.query.format as string || "json";

    // Apply the SAME type/severity/search filters the list (handleGetIocs)
    // applies, so exporting a filtered view returns exactly the filtered rows.
    // Previously the export ignored every filter and dumped the whole active
    // set — an analyst viewing type=IP&severity=critical and clicking Export got
    // the tenant's entire IOC set, a CSV/STIX file that didn't match the screen
    // and leaked rows they'd filtered out.
    const conds: any[] = [eq(iocEntries.tenantId, tenantId)];
    // Default to active-only (this is the feed/STIX export), but let a caller
    // mirror the list — which shows active AND inactive — with ?includeInactive=true.
    if (String(req.query.includeInactive) !== "true") {
      conds.push(eq(iocEntries.isActive, true));
    }
    // Canonicalize the type filter exactly as create/list do (ip -> IP), or the
    // documented lowercase value would match nothing against the stored enum.
    const IOC_CANON: Record<string, string> = { ip: "IP", domain: "Domain", url: "URL", hash: "Hash", email: "Email", registry: "Registry", file: "File" };
    const rawType = typeof req.query.type === "string" && req.query.type !== "all" ? req.query.type.trim() : "";
    if (rawType) conds.push(eq(iocEntries.type, (IOC_CANON[rawType.toLowerCase()] ?? rawType) as any));
    // `severity` is the documented alias for threatLevel (as on the list).
    const rawTl = (typeof req.query.threatLevel === "string" && req.query.threatLevel !== "all") ? req.query.threatLevel
                : (typeof req.query.severity === "string" && req.query.severity !== "all") ? req.query.severity : "";
    if (rawTl) conds.push(eq(iocEntries.threatLevel, rawTl as any));
    // Free-text search over value + description, matching searchIocEntries.
    // Escape LIKE metacharacters so a literal % / _ in the query isn't a wildcard.
    const search = typeof req.query.search === "string" ? req.query.search.trim() : "";
    if (search) {
      const like = `%${search.replace(/[\\%_]/g, (m) => `\\${m}`)}%`;
      conds.push(or(ilike(iocEntries.value, like), ilike(iocEntries.description, like)));
    }

    const iocs = await db.select().from(iocEntries)
      .where(and(...conds))
      .orderBy(desc(iocEntries.createdAt))
      .limit(100_000);

    // Tell the caller what it got: the row count, and whether the 100,000-row
    // ceiling cut the set — the IOC page's Export reads both for its toast.
    res.setHeader("X-Export-Row-Count", String(iocs.length));
    res.setHeader("X-Export-Truncated", iocs.length >= 100_000 ? "true" : "false");
    // Bulk data egress is audit-critical everywhere else (backup/forensic routes);
    // this dumps the tenant's entire active IOC set, so it must leave an audit trail.
    auditLog(SecurityEvents.DATA_EXPORT, { action: "iocs_exported", format, rowCount: iocs.length, tenantId }, req);

    if (format === "csv") {
      // Escape EVERY field: IOC values are feed/attacker-controlled and routinely
      // contain commas (URLs), which shifted every downstream column, and a value
      // starting with =/+/-/@ executes as a formula in Excel/Sheets. Quote all
      // fields and defang formula prefixes with a leading tab (matches
      // convertLogsToCSV in routes.ts).
      const cell = (v: any) => {
        let s = String(v ?? "");
        if (/^[=+\-@\t\r]/.test(s)) s = `\t${s}`;
        return `"${s.replace(/"/g, '""')}"`;
      };
      const header = "type,value,threatLevel,source,description\n";
      const rows = iocs.map((i: any) => [i.type, i.value, i.threatLevel, i.source, i.description || ""].map(cell).join(",")).join("\n");
      res.setHeader("Content-Type", "text/csv");
      res.setHeader("Content-Disposition", "attachment; filename=exsiem-iocs.csv");
      return res.send(header + rows);
    }

    if (format === "stix") {
      // STIX 2.1 bundle
      const bundle = {
        type: "bundle",
        id: `bundle--${Date.now()}`,
        objects: iocs.map((i: any) => ({
          type: "indicator",
          id: `indicator--${i.id}`,
          created: i.createdAt,
          name: `${i.type}: ${i.value}`,
          description: i.description || "",
          // ioc_entries.type is the capitalized enum ("IP"/"Domain"/…), so the old
          // lowercase comparison never matched and emitted invalid STIX object
          // types like `[IP:value = …]` that every TAXII/STIX consumer rejects.
          // Lowercase before mapping, and escape single quotes in the value.
          pattern: (() => {
            const t = String(i.type ?? "").toLowerCase();
            const stixType = t === 'ip' ? 'ipv4-addr' : t === 'domain' ? 'domain-name'
              : t === 'url' ? 'url' : t === 'email' ? 'email-addr'
              : t === 'hash' || t === 'file' ? 'file' : t;
            const val = String(i.value ?? "").replace(/'/g, "\\'");
            return t === 'hash'
              ? `[file:hashes.'SHA-256' = '${val}']`
              : `[${stixType}:value = '${val}']`;
          })(),
          pattern_type: "stix",
          valid_from: i.createdAt,
          labels: [i.threatLevel, i.source],
        })),
      };
      res.setHeader("Content-Type", "application/json");
      return res.json(bundle);
    }

    res.json(iocs);
  } catch (error: any) {
    log.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Export failed" });
  }
});

// ══════════════════════════════════════════════════════════════════════════════
// ENGINE & PIPELINE STATS
// ══════════════════════════════════════════════════════════════════════════════

// Pipeline stats (EPS, throughput, errors)
// Process-GLOBAL realtime pipeline counters (logs processed, correlation matches,
// alerts, offenses, AI sample/analyze/error) — admin-gated for the same reason
// /stats/ingestion below is: they are platform-wide totals, so in a multi-tenant
// or MSSP deployment any authenticated viewer could infer estate-wide security
// event, detection and AI activity outside their tenant (v80 CODE-REVIEW-002).
// enforceTenantIsolation is deliberately NOT added: these counters are inherently
// process-wide, and scoping the request would only make the response LOOK
// tenant-filtered while returning the same global numbers.
router.get("/stats/pipeline", isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const stats = getPipelineStats();
    res.json(stats);
  } catch (error: any) {
    log.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Stats failed" });
  }
});

// Engine health overview.
//
// Admin-gated for the SAME reason as /stats/pipeline, and this one is easy to
// miss: the response embeds getPipelineStats() and batchLogWriter.getStats()
// wholesale — the identical process-global counters — so gating only
// /stats/pipeline would have left them reachable one route over.
// enforceTenantIsolation scopes the threat-intel feed lookup; it does nothing to
// the global blocks beside it.
router.get("/stats/engines", isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const { DETECTORS, BLADE_CONFIG } = await import("../uebaEngine");
    const { getFeeds } = await import("../threatIntelHub");
    const tenantId = (req as any).tenantId;
    const feeds = tenantId ? await getFeeds(tenantId) : [];

    res.json({
      pipeline: getPipelineStats(),
      blade: {
        detectors: DETECTORS.length,
        tactics: [...new Set(DETECTORS.map((d: any) => d.tactic))].length,
        cycleIntervalMs: BLADE_CONFIG.CYCLE_INTERVAL_MS,
        baselineWindowDays: BLADE_CONFIG.BASELINE_WINDOW_DAYS,
      },
      threatIntel: {
        feeds: feeds.length,
        activeFeeds: feeds.filter((f: any) => f.isEnabled).length,
      },
      ingestion: batchLogWriter.getStats(),
    });
  } catch (error: any) {
    log.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Engine stats failed" });
  }
});

// Log ingestion stats
// Platform-GLOBAL ingest stats (all-tenant) — admin-gated, not exposed to every
// authenticated user (cross-tenant volume inference). Matches /api/metrics + the
// /api/stream/ingest-metrics stream.
router.get("/stats/ingestion", isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
  res.json(batchLogWriter.getStats());
});

export default router;

// ══════════════════════════════════════════════════════════════════════════════
// Note: GET /offenses/:id/timeline used to live here as a duplicate of the
// canonical handler in routes.ts. The duplicate seeded entity extraction
// off offenses.source — a column that's a free-text label, not the entity
// identifier — so the handler returned 0 events on every offense for any
// caller mounted at /api/v1/. Removed; the routes.ts version is the single
// source of truth and is served from both /api/offenses/:id/timeline and
// /api/v1/offenses/:id/timeline (the latter via the same Express handler
// dispatch order).
// ══════════════════════════════════════════════════════════════════════════════
// OFFENSE EXPORT — Generate complete incident report as JSON
// ══════════════════════════════════════════════════════════════════════════════

router.get("/offenses/:id/export", isAuthenticated, requireScope("read:offenses"), enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = requestTenantId(req);
    const offenseId = req.params.id;
    if (!tenantId) return res.status(400).json({ error: "Tenant context required" });

    const [offense] = await db.select().from(offenses)
      .where(and(eq(offenses.id, offenseId), eq(offenses.tenantId, tenantId)));
    if (!offense) return res.status(404).json({ error: "Offense not found" });

    // Bulk evidence egress (offense + linked alerts + anomalies + IOC matches) —
    // audit it like the backup/forensic export paths do.
    auditLog(SecurityEvents.DATA_EXPORT, { action: "offense_evidence_exported", offenseId, tenantId }, req);

    // Pull all related data in parallel. The 3 fetches (linked alerts +
    // BLADE anomalies for the entity IPs + IOC matches for those IPs) are
    // independent of each other, so issuing them sequentially as before
    // added 2 × (single-query RTT) of pure wait per report build for no
    // reason. Promise.all halves the wall-clock for the incident report
    // endpoint.
    const ips = new Set<string>();
    if (offense.source) ips.add(offense.source);
    const descIps = (offense.description || "").match(/\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b/g);
    if (descIps) descIps.forEach((ip: any) => ips.add(ip));
    const ipList = [...ips];

    const alertsPromise = db.select().from(alerts)
      .where(and(eq(alerts.tenantId, tenantId), eq(alerts.offenseId, offenseId)))
      .limit(500);
    const anomaliesPromise: Promise<any[]> = ipList.length > 0
      ? db.select().from(uebaAnomalies)
          .where(and(
            eq(uebaAnomalies.tenantId, tenantId),
            inArray(uebaAnomalies.sourceIp, ipList),
          ))
          .limit(100)
      : Promise.resolve([] as any[]);
    const iocsPromise: Promise<any[]> = ipList.length > 0
      ? db.select().from(iocEntries)
          .where(and(
            eq(iocEntries.tenantId, tenantId),
            eq(iocEntries.isActive, true),
            inArray(iocEntries.value, ipList),
          ))
          .limit(500)
      : Promise.resolve([] as any[]);

    const [linkedAlerts, relatedAnomalies, iocMatches] = await Promise.all([
      alertsPromise,
      anomaliesPromise,
      iocsPromise,
    ]);

    const report = {
      reportType: "ExSIEM Incident Report",
      generatedAt: new Date().toISOString(),
      generatedBy: (req.user as any)?.claims?.sub || "system",
      tenant: tenantId,
      offense: {
        id: offense.id,
        title: offense.title,
        description: offense.description,
        severity: offense.severity,
        status: offense.status,
        riskScore: offense.riskScore,
        category: offense.category,
        firstSeen: offense.firstSeen,
        lastUpdated: offense.lastUpdated,
        assignedTo: offense.assignedTo,
        resolvedAt: offense.resolvedAt,
      },
      summary: {
        totalAlerts: linkedAlerts.length,
        relatedAnomalies: relatedAnomalies.length,
        iocMatches: iocMatches.length,
        affectedEntities: [...ips],
      },
      alerts: linkedAlerts.map((a: any) => ({
        id: a.id,
        title: a.title,
        description: a.description,
        severity: a.severity,
        status: a.status,
        category: a.category,
        sourceIp: a.sourceIp,
        createdAt: a.createdAt,
        mitreTechniques: a.mitreTechniqueIds,
      })),
      bladeAnomalies: relatedAnomalies.map((a: any) => ({
        id: a.id,
        type: a.anomalyType,
        category: a.anomalyCategory,
        severity: a.severity,
        description: a.description,
        sourceIp: a.sourceIp,
        baselineDeviation: a.baselineDeviation,
        detectedAt: a.detectedAt,
      })),
      threatIntelligence: iocMatches.map((i: any) => ({
        id: i.id,
        type: i.type,
        value: i.value,
        threatLevel: i.threatLevel,
        source: i.source,
        firstSeen: i.firstSeen,
        lastSeen: i.lastSeen,
      })),
      mitre: {
        tactics: [...new Set(relatedAnomalies.map((a: any) => a.anomalyCategory).filter(Boolean))],
        techniques: [...new Set(linkedAlerts.flatMap((a: any) => (a.mitreTechniqueIds as any) || []))],
      },
    };

    // Set headers for download
    const filename = `exsiem-incident-${offenseId.substring(0, 8)}-${new Date().toISOString().split("T")[0]}.json`;
    res.setHeader("Content-Type", "application/json");
    res.setHeader("Content-Disposition", `attachment; filename="${filename}"`);
    res.json(report);
  } catch (error: any) {
    log.error(`Offense export failed: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
    res.status(500).json({ error: "Export failed" });
  }
});

// ══════════════════════════════════════════════════════════════════════════════
// IOC ENRICHMENT — Lookup IP/domain in local threat intel + IOC database
// ══════════════════════════════════════════════════════════════════════════════

router.get("/enrich/:type/:value", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = requestTenantId(req);
    const { type, value } = req.params;
    if (!tenantId) return res.status(400).json({ error: "Tenant context required" });
    // Escape LIKE wildcards so user-supplied value is treated as a literal pattern
    const likeValue = value.replace(/[%_\\]/g, c => `\\${c}`);

    const result: any = {
      type,
      value,
      timestamp: new Date().toISOString(),
      enrichments: {} as any,
    };

    // 1. Check local IOC database
    const localIocs = await db.select().from(iocEntries)
      .where(and(
        eq(iocEntries.tenantId, tenantId),
        eq(iocEntries.value, value),
        eq(iocEntries.isActive, true),
      ))
      .limit(10);
    result.enrichments.localIocs = localIocs.map((i: any) => ({
      threatLevel: i.threatLevel,
      source: i.source,
      tags: i.tags,
      firstSeen: i.firstSeen,
    }));

    // 2. Count alerts associated with this value
    const alertsByValue = await db.select({ count: sql<number>`count(*)::int` }).from(alerts)
      .where(and(
        eq(alerts.tenantId, tenantId),
        ilike(alerts.description, `%${likeValue}%`),
      ));
    result.enrichments.alertCount = alertsByValue[0]?.count || 0;

    // 3. Find related BLADE anomalies (if it's an IP)
    if (type === "ip") {
      const anomalies = await db.select().from(uebaAnomalies)
        .where(and(
          eq(uebaAnomalies.tenantId, tenantId),
          eq(uebaAnomalies.sourceIp, value),
        ))
        .limit(10);
      result.enrichments.bladeAnomalies = anomalies.map((a: any) => ({
        type: a.anomalyType,
        severity: a.severity,
        detectedAt: a.detectedAt,
      }));
    }

    // 4. Risk score calculation
    let riskScore = 0;
    if (localIocs.length > 0) riskScore += 40;
    if (localIocs.some((i: any) => i.threatLevel === "critical")) riskScore += 30;
    if (localIocs.some((i: any) => i.threatLevel === "high")) riskScore += 20;
    if (result.enrichments.alertCount > 5) riskScore += 20;
    if (result.enrichments.bladeAnomalies?.length > 0) riskScore += 10;
    result.riskScore = Math.min(100, riskScore);
    result.verdict = riskScore >= 70 ? "malicious" : riskScore >= 40 ? "suspicious" : riskScore > 0 ? "low_risk" : "unknown";

    res.json(result);
  } catch (error: any) {
    log.error(`Enrichment failed: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
    res.status(500).json({ error: "Enrichment failed" });
  }
});

// ══════════════════════════════════════════════════════════════════════════════
// IOC IMPORT FROM TEXT — Paste a list, auto-detect types, bulk insert
// ══════════════════════════════════════════════════════════════════════════════

router.post("/iocs/quick-import", isAuthenticated, requireContentDev, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = requestTenantId(req);
    const { text, source, threatLevel } = req.body;
    if (!tenantId) return res.status(400).json({ error: "Tenant context required" });
    if (!text || typeof text !== "string") return res.status(400).json({ error: "text is required" });

    const lines = text.split(/[\n,;\s]+/).map((s: any) => s.trim()).filter(Boolean);

    // Pattern matchers for auto-detection
    const ipv4 = /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/;
    const sha256 = /^[a-f0-9]{64}$/i;
    const md5 = /^[a-f0-9]{32}$/i;
    const sha1 = /^[a-f0-9]{40}$/i;
    const domain = /^([a-z0-9-]+\.)+[a-z]{2,}$/i;
    const url = /^https?:\/\//i;
    const email = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

    let imported = 0;
    let skipped = 0;
    const errors: string[] = [];

    for (const line of lines) {
      // Map to the canonical iocEntries type enum
      // (["IP","Domain","URL","Hash","Email","Registry","File"]). The previous
      // values ("ip","hash_sha256","url",…) matched none of them, so every
      // quick-imported IOC was stored with a type the UI filters, correlation
      // and dedup don't recognize.
      let type: string | null = null;
      if (ipv4.test(line)) type = "IP";
      else if (sha256.test(line) || sha1.test(line) || md5.test(line)) type = "Hash";
      else if (url.test(line)) type = "URL";
      else if (email.test(line)) type = "Email";
      else if (domain.test(line)) type = "Domain";

      if (!type) {
        skipped++;
        continue;
      }

      try {
        await db.insert(iocEntries).values({
          tenantId,
          type,
          value: line,
          source: source || "quick-import",
          threatLevel: IOC_LEVELS.has(threatLevel) ? threatLevel : "medium",
          // Was a hardcoded 75 on every pasted line. Nothing in this importer
          // assesses an indicator, so 75 was a number the analyst never gave and
          // the system never derived — yet it is what downstream scoring reads.
          // Take it from the request when the analyst supplies one; otherwise
          // leave it unset so the column default applies rather than a
          // manufactured per-import figure.
          ...(Number.isFinite(Number(req.body?.confidence))
            ? { confidence: Math.max(0, Math.min(100, Number(req.body.confidence))) }
            : {}),
          isActive: true,
          firstSeen: new Date(),
          lastSeen: new Date(),
        } as any).onConflictDoNothing();
        imported++;
      } catch (e: any) {
        errors.push(`${line}: ${e.message}`);
      }
    }

    res.json({
      success: true,
      imported,
      skipped,
      total: lines.length,
      errors: errors.slice(0, 10),
    });
  } catch (error: any) {
    log.error(`Quick IOC import failed: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
    res.status(500).json({ error: "Import failed" });
  }
});


// ══════════════════════════════════════════════════════════════════════════════
// DEMO SEEDER — Quick evaluation without setting up real log sources
// ══════════════════════════════════════════════════════════════════════════════



// ══════════════════════════════════════════════════════════════════════════════
// LOG SOURCE HEALTH — Detect silent sources (SOC failure mode #1)
// ══════════════════════════════════════════════════════════════════════════════

router.get("/log-sources/health", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = requestTenantId(req);
    if (!tenantId) return res.status(400).json({ error: "Tenant context required" });

    const { logIngestionSources } = await import("@shared/schema");

    const sources = await db.select().from(logIngestionSources)
      .where(eq(logIngestionSources.tenantId, tenantId))
      .limit(1000);

    const now = Date.now();
    const silentThresholdMs = 15 * 60 * 1000;    // 15 min = silent warning
    const deadThresholdMs = 60 * 60 * 1000;      // 1 hour = dead

    const summary = {
      total: sources.length,
      active: 0,
      silent: 0,
      dead: 0,
      disabled: 0,
      errored: 0,
    };

    const health = sources.map((s: any) => {
      const lastSeen = s.lastEventAt ? new Date(s.lastEventAt).getTime() : 0;
      const silentForMs = lastSeen ? now - lastSeen : Infinity;

      let healthStatus: "active" | "silent" | "dead" | "disabled" | "error";
      if (!s.isEnabled) {
        healthStatus = "disabled";
        summary.disabled++;
      } else if (s.status === "error") {
        healthStatus = "error";
        summary.errored++;
      } else if (lastSeen === 0 || silentForMs >= deadThresholdMs) {
        healthStatus = "dead";
        summary.dead++;
      } else if (silentForMs >= silentThresholdMs) {
        healthStatus = "silent";
        summary.silent++;
      } else {
        healthStatus = "active";
        summary.active++;
      }

      return {
        id: s.id,
        name: s.name,
        sourceType: s.sourceType,
        healthStatus,
        lastEventAt: s.lastEventAt,
        silentForMs: silentForMs === Infinity ? null : silentForMs,
        silentForHuman: silentForMs === Infinity ? "never" :
          silentForMs < 60000 ? `${Math.round(silentForMs / 1000)}s` :
          silentForMs < 3600000 ? `${Math.round(silentForMs / 60000)}m` :
          silentForMs < 86400000 ? `${Math.round(silentForMs / 3600000)}h` :
          `${Math.round(silentForMs / 86400000)}d`,
        eventsReceived: s.eventsReceived || 0,
        eventsDropped: s.eventsDropped || 0,
        errorMessage: s.errorMessage,
      };
    });

    // Sort: unhealthy first
    const healthOrder: Record<string, number> = { dead: 0, error: 1, silent: 2, active: 3, disabled: 4 };
    health.sort((a: any, b: any) => (healthOrder[a.healthStatus] ?? 99) - (healthOrder[b.healthStatus] ?? 99));

    res.json({
      summary,
      sources: health,
      thresholds: {
        silentMinutes: silentThresholdMs / 60000,
        deadMinutes: deadThresholdMs / 60000,
      },
    });
  } catch (error: any) {
    log.error(`Source health check failed: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
    res.status(500).json({ error: "Health check failed" });
  }
});


// ══════════════════════════════════════════════════════════════════════════════
// ENTITY PIVOT — Click an IP/user, see everything ExSIEM knows about it
// ══════════════════════════════════════════════════════════════════════════════

router.get("/entities/:type/:value/dossier", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = requestTenantId(req);
    const { type, value } = req.params;
    if (!tenantId) return res.status(400).json({ error: "Tenant context required" });
    const likeValue = value.replace(/[%_\\]/g, c => `\\${c}`);

    const since = new Date(Date.now() - 30 * 24 * 3600000); // Last 30 days

    const dossier: any = {
      type,
      value,
      lookedUpAt: new Date().toISOString(),
    };

    if (type === "ip") {
      // All alerts where this IP was source or destination
      const relatedAlerts = await db.select().from(alerts)
        .where(and(
          eq(alerts.tenantId, tenantId),
          or(eq((alerts as any).sourceIp, value), eq((alerts as any).destinationIp, value), ilike(alerts.description, `%${likeValue}%`)),
        ))
        .orderBy(desc(alerts.createdAt))
        .limit(50);

      dossier.alerts = {
        total: relatedAlerts.length,
        bySeverity: {
          critical: relatedAlerts.filter((a: any) => a.severity === "critical").length,
          high: relatedAlerts.filter((a: any) => a.severity === "high").length,
          medium: relatedAlerts.filter((a: any) => a.severity === "medium").length,
          low: relatedAlerts.filter((a: any) => a.severity === "low").length,
        },
        recent: relatedAlerts.slice(0, 10).map((a: any) => ({
          id: a.id,
          title: a.title,
          severity: a.severity,
          createdAt: a.createdAt,
          offenseId: a.offenseId,
        })),
      };

      // Offenses linked via the alerts
      const offenseIds = [...new Set(relatedAlerts.map((a: any) => a.offenseId).filter(Boolean))] as string[];
      if (offenseIds.length > 0) {
        const relatedOffenses = await db.select().from(offenses)
          .where(and(
            eq(offenses.tenantId, tenantId),
            inArray(offenses.id, offenseIds),
          ))
          .limit(100);
        dossier.offenses = {
          total: relatedOffenses.length,
          list: relatedOffenses.map((o: any) => ({
            id: o.id,
            title: o.title,
            severity: o.severity,
            status: o.status,
            riskScore: o.riskScore,
          })),
        };
      } else {
        dossier.offenses = { total: 0, list: [] };
      }

      // BLADE anomalies
      const anomalies = await db.select().from(uebaAnomalies)
        .where(and(
          eq(uebaAnomalies.tenantId, tenantId),
          eq(uebaAnomalies.sourceIp, value),
          gte(uebaAnomalies.detectedAt, since),
        ))
        .orderBy(desc(uebaAnomalies.detectedAt))
        .limit(30);

      dossier.bladeAnomalies = {
        total: anomalies.length,
        byTactic: anomalies.reduce((acc: any, a: any) => {
          const tactic = a.anomalyCategory || "unknown";
          acc[tactic] = (acc[tactic] || 0) + 1;
          return acc;
        }, {}),
        recent: anomalies.slice(0, 10).map((a: any) => ({
          id: a.id,
          type: a.anomalyType,
          severity: a.severity,
          tactic: a.anomalyCategory,
          detectedAt: a.detectedAt,
        })),
      };

      // Threat intel matches
      const iocs = await db.select().from(iocEntries)
        .where(and(
          eq(iocEntries.tenantId, tenantId),
          eq(iocEntries.value, value),
          eq(iocEntries.isActive, true),
        ))
        .limit(10);

      dossier.threatIntel = {
        matched: iocs.length > 0,
        entries: iocs.map((i: any) => ({
          source: i.source,
          threatLevel: i.threatLevel,
          confidence: i.confidence,
          firstSeen: i.firstSeen,
          tags: i.tags,
        })),
      };

      // Log volume — how many logs involve this IP
      const [logCount] = await db.select({ count: sql<number>`count(*)::int` })
        .from(securityLogs)
        .where(and(
          eq(securityLogs.tenantId, tenantId),
          sql`(${securityLogs.sourceIp} = ${value} OR ${securityLogs.destinationIp} = ${value})`,
          gte(securityLogs.timestamp, since),
        ));

      dossier.logVolume = {
        total: logCount?.count || 0,
        timeRange: "30d",
      };

      // Risk score
      let riskScore = 0;
      if (dossier.threatIntel.matched) riskScore += 40;
      if (dossier.threatIntel.entries.some((i: any) => i.threatLevel === "critical")) riskScore += 20;
      if (dossier.alerts.bySeverity.critical > 0) riskScore += 20;
      if (dossier.alerts.bySeverity.high > 2) riskScore += 15;
      if (dossier.bladeAnomalies.total > 5) riskScore += 15;
      if (dossier.offenses.list.some((o: any) => o.severity === "critical")) riskScore += 10;
      dossier.riskScore = Math.min(100, riskScore);
      dossier.verdict = riskScore >= 70 ? "HIGH RISK" : riskScore >= 40 ? "SUSPICIOUS" : riskScore > 0 ? "LOW RISK" : "CLEAN";
    } else if (type === "user") {
      // User dossier
      const relatedAlerts = await db.select().from(alerts)
        .where(and(
          eq(alerts.tenantId, tenantId),
          ilike(alerts.description, `%${likeValue}%`),
        ))
        .orderBy(desc(alerts.createdAt))
        .limit(50);

      dossier.alerts = {
        total: relatedAlerts.length,
        recent: relatedAlerts.slice(0, 10).map((a: any) => ({
          id: a.id,
          title: a.title,
          severity: a.severity,
          createdAt: a.createdAt,
        })),
      };

      // User profile from UEBA
      const { uebaUserProfiles } = await import("@shared/schema");
      const [profile] = await db.select().from(uebaUserProfiles)
        .where(and(
          eq(uebaUserProfiles.tenantId, tenantId),
          eq(uebaUserProfiles.username, value),
        ));

      if (profile) {
        dossier.userProfile = {
          riskScore: profile.riskScore,
          riskLevel: profile.riskLevel,
          anomalyCount30Days: profile.anomalyCount30Days,
          lastAnomalyAt: profile.lastAnomalyAt,
        };
      }

      dossier.riskScore = profile?.riskScore || 0;
      dossier.verdict = dossier.riskScore >= 70 ? "HIGH RISK" : dossier.riskScore >= 40 ? "SUSPICIOUS" : "LOW RISK";
    }

    res.json(dossier);
  } catch (error: any) {
    log.error(`Entity dossier failed: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
    res.status(500).json({ error: "Dossier failed" });
  }
});


// ══════════════════════════════════════════════════════════════════════════════
// SECURE BACKUP — Encrypted backup/restore with passphrase protection
// ══════════════════════════════════════════════════════════════════════════════

router.post("/backups/secure/create", isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const user: any = req.user;
    // Only admin role can create secure backups
    if (!roleAtLeast(user?.role, "admin")) {
      return res.status(403).json({ error: "Admin role required for secure backups" });
    }

    const { passphrase } = req.body;
    if (!passphrase || typeof passphrase !== "string" || passphrase.length < 12) {
      return res.status(400).json({
        error: "Passphrase required (minimum 12 characters). Store it securely — it cannot be recovered.",
      });
    }

    const { createSecureBackup } = await import("../secureBackupService");
    const metadata = await createSecureBackup(
      passphrase,
      user?.claims?.sub,
      (req as any).tenantId,
    );

    // Audit: a secure backup writes the tenant's ENTIRE dataset — including encrypted
    // credential material (users.passwordHash/mfaSecret/backupCodes, apiKeys.keyHash,
    // integrationConnectors.config) plus offenses/alerts/audit-events — to disk. Bulk
    // data egress is audit-critical everywhere else (the plain-backup, forensic, and
    // IOC/offense-export routes all emit DATA_EXPORT); this, the MOST sensitive
    // snapshot path, was the one privileged egress with no queryable audit record (a
    // winston line is not the audit trail). Mirror backupRoutes.ts.
    // Record the OUTCOME (OPS-07): a failed attempt exported nothing.
    if (metadata.status === "completed") {
      auditLog(SecurityEvents.DATA_EXPORT, { action: "secure_backup_created", status: metadata.status, backupId: metadata.id, totalRecords: metadata.totalRecords, sizeBytes: metadata.sizeBytes, truncated: metadata.truncated === true, tenantId: (req as any).tenantId }, req);
    } else {
      auditLog(SecurityEvents.DATA_EXPORT, { action: "secure_backup_failed", status: metadata.status, backupId: metadata.id, error: metadata.error, failedTables: (metadata.failedTables ?? []).map((f) => f.table), tenantId: (req as any).tenantId }, req);
    }

    // Never return the passphrase. A backup that did not complete is not a
    // 200 (OPS-07; same contract as POST /api/backups, B54-OPS-007).
    const { backupOutcomeHttpStatus } = await import("../backupStorage");
    res.status(backupOutcomeHttpStatus(metadata)).json({
      success: metadata.status === "completed",
      ...(metadata.status !== "completed" ? { error: metadata.error || "Backup failed", message: metadata.error || "Backup failed", failedTables: metadata.failedTables ?? [] } : {}),
      backupId: metadata.id,
      timestamp: metadata.timestamp,
      totalRecords: metadata.totalRecords,
      sensitiveRecords: metadata.sensitiveRecords,
      sizeBytes: metadata.sizeBytes,
      tables: metadata.tables,
      // Truncation surfacing (item #235, additive): a capped backup must be
      // distinguishable from a complete one in the API response.
      truncated: metadata.truncated === true,
      truncatedTables: metadata.truncatedTables ?? [],
      warning: "Store your passphrase securely. It cannot be recovered and is required to restore this backup.",
      // OPS-20: a tenant application export, not a whole-deployment recovery point.
      recoveryScope: (await import("../secureBackupService")).BACKUP_RECOVERY_SCOPE,
    });
  } catch (error: any) {
    log.error(`Secure backup failed: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
    res.status(500).json({ error: "Backup failed" });
  }
});

router.get("/backups/secure/history", isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const user: any = req.user;
    if (!roleAtLeast(user?.role, "admin")) {
      return res.status(403).json({ error: "Admin role required" });
    }

    const { getSecureBackupHistory } = await import("../secureBackupService");
    const history = await getSecureBackupHistory((req as any).tenantId);

    // Strip verification hash and salt from public response
    const sanitized = history.map((h: any) => ({
      id: h.id,
      timestamp: h.timestamp,
      formatVersion: h.formatVersion,
      tables: h.tables,
      totalRecords: h.totalRecords,
      sensitiveRecords: h.sensitiveRecords,
      sizeBytes: h.sizeBytes,
      status: h.status,
      createdBy: h.createdBy,
      // Truncation surfacing (item #235, additive)
      truncated: h.truncated === true,
      truncatedTables: h.truncatedTables ?? [],
    }));

    res.json({ backups: sanitized });
  } catch (error: any) {
    log.error(`Backup history fetch failed: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
    res.status(500).json({ error: "Failed to fetch backup history" });
  }
});

router.post("/backups/secure/verify", isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const user: any = req.user;
    if (!roleAtLeast(user?.role, "admin")) {
      return res.status(403).json({ error: "Admin role required" });
    }

    const { backupId, passphrase } = req.body;
    if (!backupId || !passphrase) {
      return res.status(400).json({ error: "backupId and passphrase required" });
    }

    const { getSecureBackupHistory, verifyBackupPassphrase } = await import("../secureBackupService");
    const history = await getSecureBackupHistory((req as any).tenantId);
    const backup = history.find((b: any) => b.id === backupId);
    if (!backup || !backup.storagePath) {
      return res.status(404).json({ error: "Backup not found" });
    }

    const result = await verifyBackupPassphrase(backup.storagePath, passphrase);
    res.json(result);
  } catch (error: any) {
    log.error(`Backup verification failed: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
    res.status(500).json({ error: "Verification failed" });
  }
});

router.post("/backups/secure/:id/restore", isAuthenticated, requireSuperAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const user: any = req.user;
    // Restore writes over live data — hold it to the highest bar (superadmin),
    // above create/verify/delete (admin). A wrong-tenant or replace-mode restore
    // is the most consequential action in this router.
    if (!roleAtLeast(user?.role, "superadmin")) {
      return res.status(403).json({ error: "Superadmin role required to restore a backup" });
    }

    const { passphrase, mode } = req.body;
    if (!passphrase || typeof passphrase !== "string") {
      return res.status(400).json({ error: "passphrase required" });
    }
    if (mode !== undefined && mode !== "merge" && mode !== "replace") {
      return res.status(400).json({ error: "mode must be 'merge' (default) or 'replace'" });
    }

    const tenantId = (req as any).tenantId;
    const { getSecureBackupHistory, restoreSecureBackup } = await import("../secureBackupService");
    // Ownership: only a backup belonging to the caller's tenant is resolvable.
    const history = await getSecureBackupHistory(tenantId);
    const backup = history.find((b: any) => b.id === req.params.id);
    if (!backup || !backup.storagePath) {
      return res.status(404).json({ error: "Backup not found" });
    }

    const result = await restoreSecureBackup(backup.storagePath, passphrase, tenantId, { mode });
    if (!result.ok && result.errors.some(e => e.includes("decryption failed"))) {
      // Wrong passphrase / corrupt file — nothing was written.
      return res.status(400).json({ error: "Restore failed: incorrect passphrase or corrupt backup", detail: result.errors });
    }
    // Restoring rewrites live tenant data (users, roles, offenses, audit trail).
    // This is one of the most sensitive privileged operations — record it.
    auditLog(SecurityEvents.DATA_EXPORT, { action: result.ok ? "secure_backup_restored" : "secure_backup_restore_incomplete", backupId: req.params.id, mode: result.mode, totalRestored: result.totalRestored, ok: result.ok, tenantId }, req);
    // An incomplete restore (a refused foreign row, a foreign-owned id, an
    // insert error) is not a 200 (OPS-08/OPS-09); the per-table outcome says why.
    res.status(result.ok ? 200 : 422).json(result);
  } catch (error: any) {
    log.error(`Secure backup restore failed: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
    res.status(500).json({ error: "Restore failed" });
  }
});

router.delete("/backups/secure/:id", isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const user: any = req.user;
    if (!roleAtLeast(user?.role, "admin")) {
      return res.status(403).json({ error: "Admin role required" });
    }

    const { deleteSecureBackup } = await import("../secureBackupService");
    const deleted = await deleteSecureBackup(req.params.id, (req as any).tenantId);
    if (!deleted) return res.status(404).json({ error: "Backup not found" });
    // Destroying a full-tenant snapshot artifact is a chain-of-custody event — record it.
    auditLog(SecurityEvents.DATA_EXPORT, { action: "secure_backup_deleted", backupId: req.params.id, tenantId: (req as any).tenantId }, req);
    res.json({ success: true });
  } catch (error: any) {
    log.error(`Backup deletion failed: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
    res.status(500).json({ error: "Deletion failed" });
  }
});

