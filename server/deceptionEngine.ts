// INTEGRATION REQUIRED - Add to server/index.ts:
// import { initDeceptionEngine } from "./deceptionEngine";
// initDeceptionEngine(app); // add BEFORE registerRoutes(app) so traps are registered first

/**
 * ExSIEM Deception Layer Engine v1.0.0
 *
 * Manages honeypot/trap HTTP endpoints and honey tokens (fake credentials).
 * Fires instant critical alerts whenever a trap is triggered.
 *
 * Built-in traps pre-seeded on first init:
 *   /.env, /admin, /.git/config, /backup.sql,
 *   /wp-admin/admin-ajax.php, /api/v1/admin/export
 */

import type { Express, Request, Response, NextFunction } from "express";
import { db } from "./db";
import { wsManager } from "./websocket";
import { createChildLogger } from "./logger";
import { alerts, tenants, DEFAULT_TENANT_ID } from "@shared/schema";

// Built-in decoy paths (/.env, /admin, …) are generic internet scan-bait served on
// the SHARED product origin, not tenant-specific infrastructure. Owning them ONCE
// under the platform/system tenant (rather than seeding an identical copy per
// tenant) means a probe produces a single platform-level detection instead of
// firing an arbitrary tenant's trap (silent loss for the rest) or every tenant's
// (fleet-wide background-scan noise). Custom, tenant-planted decoys stay
// tenant-scoped (and single-owner via the collision guard).
const PLATFORM_TENANT_ID = DEFAULT_TENANT_ID;
import { workerId } from "./cluster";
import {
  pgTable, text, varchar, timestamp, jsonb, integer, boolean, index,
} from "drizzle-orm/pg-core";
import { sql, eq, ne, and, gte, desc, count, inArray, notInArray } from "drizzle-orm";
import { createHash, randomBytes } from "crypto";
import { TRIPWIRE_KIND, classifyTripwireVisitor, tripwireAlert } from "./agentTripwire";
import { DECOY_KIND, DECOY_FORMATS, decoyAlert, type DecoyFormat } from "./agentDecoy";

const log = createChildLogger("deception");

// ── Inline Drizzle Schema ─────────────────────────────────────────────────────

export const honeypots = pgTable("honeypots", {
  id:               varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId:         varchar("tenant_id").notNull(),
  name:             text("name").notNull(),
  description:      text("description"),
  honeypotType:     text("honeypot_type", {
    enum: ["http_endpoint", "fake_login", "honey_token", "canary_file", "fake_service", "dns_sinkhole"],
  }).notNull().default("http_endpoint"),
  path:             text("path"),          // URL path for HTTP honeypots
  tokenValue:       text("token_value"),   // fake credential / key for honey tokens
  isActive:         boolean("is_active").default(true),
  triggerCount:     integer("trigger_count").default(0),
  lastTriggeredAt:  timestamp("last_triggered_at"),
  alertSeverity:    text("alert_severity", {
    enum: ["critical", "high", "medium"],
  }).notNull().default("critical"),
  responseTemplate: text("response_template"), // what to return to the attacker
  // Set SERVER-SIDE only, when a superadmin authors a decoy whose content type can
  // execute script (text/html or XML). Traps serve on the shared product origin, so
  // such a body runs in the real origin against every tenant's session — a
  // privilege a per-tenant admin must not have. Never accepted from request input.
  activeContentApproved: boolean("active_content_approved").notNull().default(false),
  metadata:         jsonb("metadata"),
  createdBy:        varchar("created_by"),
  createdAt:        timestamp("created_at").defaultNow(),
  updatedAt:        timestamp("updated_at").defaultNow(),
}, (t) => [
  index("idx_honeypots_tenant").on(t.tenantId),
  index("idx_honeypots_path").on(t.path),
  index("idx_honeypots_active").on(t.isActive),
  index("idx_honeypots_type").on(t.honeypotType),
]);

export const deceptionEvents = pgTable("deception_events", {
  id:                  varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId:            varchar("tenant_id").notNull(),
  honeypotId:          varchar("honeypot_id").notNull(),
  eventType:           text("event_type", {
    enum: ["http_request", "token_used", "credential_attempt", "scan_detected"],
  }).notNull().default("http_request"),
  sourceIp:            text("source_ip"),
  sourcePort:          text("source_port"),
  userAgent:           text("user_agent"),
  requestMethod:       text("request_method"),
  requestPath:         text("request_path"),
  requestBody:         text("request_body"),
  requestHeaders:      jsonb("request_headers"),
  tokenValue:          text("token_value"),
  attackerFingerprint: text("attacker_fingerprint"),
  geoCountry:          text("geo_country"),
  geoCity:             text("geo_city"),
  isTor:               boolean("is_tor").default(false),
  isVpn:               boolean("is_vpn").default(false),
  isProxy:             boolean("is_proxy").default(false),
  alertId:             varchar("alert_id"),
  rawRequest:          text("raw_request"),
  isTest:              boolean("is_test").default(false),
  createdAt:           timestamp("created_at").defaultNow(),
}, (t) => [
  index("idx_deception_events_tenant").on(t.tenantId),
  index("idx_deception_events_honeypot").on(t.honeypotId),
  index("idx_deception_events_source_ip").on(t.sourceIp),
  index("idx_deception_events_created_at").on(t.createdAt),
]);

// ── Type exports ─────────────────────────────────────────────────────────────

export type Honeypot = typeof honeypots.$inferSelect;
export type DeceptionEvent = typeof deceptionEvents.$inferSelect;

// ── Built-in trap definitions ─────────────────────────────────────────────────

interface TrapTemplate {
  name: string;
  description: string;
  honeypotType: "http_endpoint" | "fake_login" | "honey_token" | "canary_file" | "fake_service" | "dns_sinkhole";
  path: string;
  alertSeverity: "critical" | "high" | "medium";
  responseTemplate: string;
}

const BUILT_IN_TRAPS: TrapTemplate[] = [
  {
    name: "Fake .env File",
    description: "Attractor for automated scanners harvesting environment secrets",
    honeypotType: "canary_file",
    path: "/.env",
    alertSeverity: "critical",
    responseTemplate: JSON.stringify({
      content: [
        "DB_HOST=prod-db-01.internal",
        "DB_USER=admin",
        "DB_PASS=Str0ng!Passw0rd#2024",
        "SECRET_KEY=supersecretkey_exsiem_canary_do_not_use",
        "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXSIEM1",
        "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXSIEMKEY",
        "STRIPE_SECRET=sk_live_canary_EXSIEM_fakecred_00000000",
      ].join("\n"),
      contentType: "text/plain",
    }),
  },
  {
    name: "Fake Admin Login",
    description: "Lures credential-stuffing bots and manual attackers",
    honeypotType: "fake_login",
    path: "/admin",
    alertSeverity: "critical",
    responseTemplate: JSON.stringify({
      content: `<!DOCTYPE html><html><head><title>Admin Panel</title></head><body>
<h2>System Administration Login</h2>
<form method="POST">
  <input type="text" name="username" placeholder="Username"/><br/>
  <input type="password" name="password" placeholder="Password"/><br/>
  <button type="submit">Login</button>
</form></body></html>`,
      contentType: "text/html",
    }),
  },
  {
    name: "Fake Git Config",
    description: "Exposes fake repository credentials to harvest attacker tools",
    honeypotType: "canary_file",
    path: "/.git/config",
    alertSeverity: "critical",
    responseTemplate: JSON.stringify({
      content: [
        "[core]",
        "\trepositoryformatversion = 0",
        "\tfilemode = true",
        "[remote \"origin\"]",
        "\turl = https://admin:canary_token_git_exsiem@github.com/internal/siem-config.git",
        "\tfetch = +refs/heads/*:refs/remotes/origin/*",
      ].join("\n"),
      contentType: "text/plain",
    }),
  },
  {
    name: "Fake DB Backup",
    description: "Simulates a database dump download to detect data-theft attempts",
    honeypotType: "canary_file",
    path: "/backup.sql",
    alertSeverity: "critical",
    responseTemplate: JSON.stringify({
      content: [
        "-- ExSIEM Database Backup (CANARY - DO NOT USE)",
        "-- Generated: 2024-01-01 00:00:00",
        "-- Version: MySQL 8.0.32",
        "",
        "CREATE DATABASE `siem_prod`;",
        "USE `siem_prod`;",
        "",
        "INSERT INTO `users` VALUES (1,'admin','$2b$10$canaryHashDoNotUse','admin@company.com');",
      ].join("\n"),
      contentType: "text/plain",
    }),
  },
  {
    name: "Fake WordPress Admin",
    description: "WordPress honeypot — catches automated WP exploitation toolkits",
    honeypotType: "http_endpoint",
    path: "/wp-admin/admin-ajax.php",
    alertSeverity: "high",
    responseTemplate: JSON.stringify({
      content: JSON.stringify({ success: false, data: "0" }),
      contentType: "application/json",
    }),
  },
  {
    name: "Fake Admin Export API",
    description: "API endpoint honeypot targeting insider threats and API key abuse",
    honeypotType: "http_endpoint",
    // NOT under /api — the reserved-namespace guard (isReservedHoneypotPath) refuses to
    // register any honeypot whose first segment is a reserved root (api/downloads/…), so
    // the old "/api/v1/admin/export" was seeded + listed in the UI but never attached a
    // handler and could never fire. Use a non-reserved decoy path.
    path: "/admin-export",
    alertSeverity: "critical",
    responseTemplate: JSON.stringify({
      content: JSON.stringify({
        export_id: "exp_canary_exsiem_001",
        status: "processing",
        records: 84721,
        estimated_size_mb: 412,
        download_token: "tok_canary_EXSIEM_DoNotUse_00000",
      }),
      contentType: "application/json",
    }),
  },
];

// ── In-memory route registry ──────────────────────────────────────────────────
// Maps path → handler wrapper so we can deregister later.
// Keyed by path → array so multiple tenants can each have a honeypot at the same path
const activeRoutes = new Map<string, Array<{ honeypotId: string; tenantId: string }>>();

// Paths whose Express `app.all(path, …)` handler has been registered. Express
// routes can't be removed, so this is tracked separately from activeRoutes
// (which holds the currently-ACTIVE metas): a path may have a live Express
// handler while activeRoutes has dropped its metas (e.g. after deactivation).
// This lets reconcileHoneypotRoute re-add metas on reactivation without
// registering a second Express handler for the same path (which would double-fire
// events and send the response twice).
const registeredExpressPaths = new Set<string>();

// Per-(sourceIp,path) dedup for decoy hits. The decoy endpoints are
// unauthenticated (attackers must reach them), so without this a single looped
// `curl /.env` is an unauthenticated write-amplification DoS (one alert + event
// + WS broadcast per hit per tenant). Bounded map, oldest-first eviction.
const DECOY_HIT_TTL_MS = 60_000;
const DECOY_HIT_MAX = 50_000;
const recentDecoyHits = new Map<string, number>();
/**
 * Per-tenant alert budget for decoy hits. decoyHitSeen dedups (ip, path) for a
 * minute, which a rotating source pool (an IPv6 /64, a small botnet, or a
 * spoofed X-Forwarded-For when Node is exposed without a proxy) defeats: every
 * new address minted one critical alert per trap. Past the budget, hits are
 * still served and counted but roll into ONE "storm" alert per window.
 */
const DECOY_ALERT_BUDGET_PER_MIN = Math.max(1, parseInt(process.env.DECEPTION_ALERTS_PER_MINUTE ?? "", 10) || 30);
const decoyAlertWindow = new Map<string, { start: number; count: number; stormAlerted: boolean }>();
let decoyHitsOverBudget = 0;
/** Decoy hits that were served and counted but not individually alerted (over the per-minute budget). */
export function getDecoyHitsOverBudget(): number { return decoyHitsOverBudget; }
export function decoyAlertBudgetAllows(tenantId: string, now = Date.now()): { allowed: boolean; firstOverBudget: boolean } {
  let w = decoyAlertWindow.get(tenantId);
  if (!w || now - w.start >= 60_000) { w = { start: now, count: 0, stormAlerted: false }; decoyAlertWindow.set(tenantId, w); }
  if (decoyAlertWindow.size > 10_000) decoyAlertWindow.clear();
  w.count++;
  if (w.count <= DECOY_ALERT_BUDGET_PER_MIN) return { allowed: true, firstOverBudget: false };
  const first = !w.stormAlerted; w.stormAlerted = true;
  return { allowed: false, firstOverBudget: first };
}

function decoyHitSeen(sourceIp: string, path: string): boolean {
  const key = `${sourceIp}:${path}`;
  const now = Date.now();
  const prev = recentDecoyHits.get(key);
  if (prev !== undefined && now - prev < DECOY_HIT_TTL_MS) return true;
  if (!recentDecoyHits.has(key) && recentDecoyHits.size >= DECOY_HIT_MAX) {
    const oldest = recentDecoyHits.keys().next().value;
    if (oldest !== undefined) recentDecoyHits.delete(oldest);
  }
  recentDecoyHits.set(key, now);
  return false;
}

// Built-in trap paths — always treated as decoys regardless of active state.
const BUILT_IN_TRAP_PATHS = new Set<string>(BUILT_IN_TRAPS.map((t) => t.path));

/**
 * Is this path a deception decoy (honeypot)? Used to EXCLUDE honeypots from the
 * route inventory and the generated API docs — listing a honeypot (e.g. the
 * /api/v1/admin/export canary that targets insider threats / API-key abuse)
 * would tell an attacker it's a trap and defeat its purpose.
 */
export function isDecoyPath(path: string): boolean {
  return BUILT_IN_TRAP_PATHS.has(path) || activeRoutes.has(path);
}

// ── Attacker fingerprint ──────────────────────────────────────────────────────

function fingerprintAttacker(ip: string, ua: string): string {
  return createHash("sha256")
    .update(`${ip}|${ua}|${Date.now().toString().slice(0, -4)}`) // 10-second bucket
    .digest("hex")
    .slice(0, 16);
}

// ── Response builder ─────────────────────────────────────────────────────────

// Content types a decoy may claim.
//
// Traps serve on the shared product origin, same-origin with the SPA and every
// tenant's session cookies, so a body whose type can execute script runs in the
// REAL origin. Types are therefore split by capability, not by taste:
//
//  - INERT types cannot execute under `X-Content-Type-Options: nosniff` (set
//    globally by securityHeaders, before the dispatcher). Any tenant admin may
//    author them.
//  - ACTIVE types can. text/html obviously; XML because an
//    `<?xml-stylesheet?>` PI has historically been a route to script. These
//    require a SUPERADMIN author, recorded on the row as activeContentApproved.
//
// Anything else — and any active type on a row that was never approved — is
// coerced to text/plain.
const INERT_TRAP_CONTENT_TYPES = new Set([
  "text/plain", "application/json", "text/csv",
]);
export const ACTIVE_TRAP_CONTENT_TYPES = new Set([
  "text/html", "application/xml", "text/xml",
]);
// Decoy bodies are meant to look like a small service response, not host a payload.
const MAX_TRAP_BODY_BYTES = 64 * 1024;

/** Normalize a declared content type to its bare type, lowercased. */
export function normalizeTrapContentType(raw: unknown): string {
  return typeof raw === "string" ? raw.split(";")[0].trim().toLowerCase() : "";
}

/** True when this decoy's declared type needs a superadmin author. */
export function trapContentTypeIsActive(raw: unknown): boolean {
  return ACTIVE_TRAP_CONTENT_TYPES.has(normalizeTrapContentType(raw));
}

function resolveTrapContentType(raw: unknown, activeApproved: boolean): string {
  const base = normalizeTrapContentType(raw);
  if (INERT_TRAP_CONTENT_TYPES.has(base)) return base;
  if (ACTIVE_TRAP_CONTENT_TYPES.has(base) && activeApproved) return base;
  return "text/plain";
}

// NOTE: a trap response deliberately carries NOTHING that distinguishes it from
// any other response on this origin.
//
// It used to overwrite the global CSP with
// `default-src 'none'; …; sandbox` and the Referrer-Policy with `no-referrer`,
// which sandboxed a tenant-authored HTML decoy — but also made every trap
// identifiable from its response headers alone. A decoy exists to be mistaken
// for the real thing; an attacker who fingerprints the fake admin login knows
// not to submit credentials to it, and can map every canary in the deployment.
// The sandbox protected against a per-tenant admin authoring script for the
// shared origin, so that authoring is now restricted to superadmin (see
// ACTIVE_TRAP_CONTENT_TYPES) rather than defended against at response time.
// Traps inherit the identical global securityHeaders as every other route.
function sendTrapResponse(res: Response, honeypot: Honeypot): void {
  try {
    if (honeypot.responseTemplate) {
      const tpl = JSON.parse(honeypot.responseTemplate) as {
        content: string;
        contentType: string;
      };
      let body = typeof tpl.content === "string" ? tpl.content : String(tpl.content ?? "");
      if (Buffer.byteLength(body, "utf8") > MAX_TRAP_BODY_BYTES) {
        body = Buffer.from(body, "utf8").subarray(0, MAX_TRAP_BODY_BYTES).toString("utf8");
      }
      res.setHeader("Content-Type",
        resolveTrapContentType(tpl.contentType, honeypot.activeContentApproved === true));
      res.status(200).send(body);
      return;
    }
  } catch {
    // fall through to default
  }
  // Fallback generic 200
  res.status(200).json({ status: "ok" });
}

// ── Core trigger logic ────────────────────────────────────────────────────────

async function handleTrapTriggered(
  req: Request,
  res: Response,
  honeypot: Honeypot,
  isTest = false,
  skipResponse = false,
): Promise<void> {
  // Use req.ip which respects the app's 'trust proxy' setting, falling back
  // to the direct socket address. Do NOT trust the raw X-Forwarded-For header
  // directly — it can be spoofed by attackers to plant a false source IP.
  const sourceIp = req.ip || req.socket?.remoteAddress || "unknown";

  // User-Agent is 100% attacker-chosen (the trip path is unauthenticated) and is
  // persisted into alerts/events. Strip control chars (log-injection / display
  // corruption) and cap length before storing — the SOC UI renders through React
  // (auto-escaped), so this is defense-in-depth against the display sink, not the
  // sole XSS control.
  const userAgent = ((req.headers["user-agent"] as string) || "")
    .replace(/[\u0000-\u001f\u007f]/g, " ")
    .slice(0, 1024);
  const fingerprint = fingerprintAttacker(sourceIp, userAgent);

  // Collect raw request info
  const rawRequest = [
    `${req.method} ${req.path} HTTP/1.1`,
    Object.entries(req.headers)
      .map(([k, v]) => `${k}: ${v}`)
      .join("\n"),
    "",
    typeof req.body === "string" ? req.body : JSON.stringify(req.body || ""),
  ].join("\n");

  // 1. Create alert — within the tenant's per-minute decoy budget. Over budget,
  //    the FIRST excess hit raises one storm alert; the rest are counted only.
  let alertId = "";
  const budget = isTest ? { allowed: true, firstOverBudget: false } : decoyAlertBudgetAllows(honeypot.tenantId);
  if (!isTest && !budget.allowed) {
    decoyHitsOverBudget++;
    if (budget.firstOverBudget) {
      try {
        await db.insert(alerts).values({
          tenantId: honeypot.tenantId,
          title: `[DECEPTION] Honeypot alert storm: more than ${DECOY_ALERT_BUDGET_PER_MIN} decoy hits in a minute`,
          description: `Decoy hits exceeded ${DECOY_ALERT_BUDGET_PER_MIN}/min for this tenant (latest: ${honeypot.name} from ${sourceIp}). Further hits this minute are counted but not alerted individually — treat as an active scan or a spoofed-source flood.`,
          severity: "high",
          category: "intrusion",
          status: "new",
          iocs: { sourceIp, userAgent, trapPath: honeypot.path, budgetPerMinute: DECOY_ALERT_BUDGET_PER_MIN },
          threatScore: 8.0,
        } as any);
      } catch (e: any) { log.warn(`decoy storm alert failed: ${e?.message ?? String(e)}`); }
    }
    if (!skipResponse) sendTrapResponse(res, honeypot);
    return;
  }
  if (!isTest) {
    try {
      // An agent tripwire says more than "a trap was touched": its address exists
      // only inside text planted to be read by a program, so the alert says what
      // obeyed it and where the text was. See server/agentTripwire.ts.
      const meta = (honeypot.metadata ?? {}) as Record<string, unknown>;
      const tripwire = meta.kind === TRIPWIRE_KIND
        ? (() => {
            const seen = classifyTripwireVisitor(req.headers as Record<string, string | string[] | undefined>);
            const plantedIn = typeof meta.plantedIn === "string" && meta.plantedIn.trim() ? meta.plantedIn.trim().slice(0, 200) : null;
            return { seen, plantedIn, alert: tripwireAlert({
              name: honeypot.name, plantedIn, path: honeypot.path ?? "", sourceIp,
              configuredSeverity: honeypot.alertSeverity as "critical" | "high" | "medium",
              visitor: seen.visitor, reason: seen.reason,
            }) };
          })()
        : null;
      // A decoy credential planted for an agent likewise: the alert names the
      // file it was planted in and the log it turned up in, and never repeats
      // the value. See server/agentDecoy.ts.
      const decoy = meta.kind === DECOY_KIND && honeypot.honeypotType === "honey_token"
        ? (() => {
            const plantedIn = typeof meta.plantedIn === "string" && meta.plantedIn.trim() ? meta.plantedIn.trim().slice(0, 200) : null;
            const format = (DECOY_FORMATS as readonly string[]).includes(String(meta.format)) ? (meta.format as DecoyFormat) : null;
            const seenRaw = (req as any).exsiemSeenIn;
            const seenIn = typeof seenRaw === "string" && seenRaw.trim() ? seenRaw.trim().slice(0, 200) : null;
            return { plantedIn, format, seenIn, alert: decoyAlert({
              name: honeypot.name, plantedIn, format, sourceIp, seenIn,
              configuredSeverity: honeypot.alertSeverity as "critical" | "high" | "medium",
            }) };
          })()
        : null;
      const severity = tripwire ? tripwire.alert.severity : decoy ? decoy.alert.severity : honeypot.alertSeverity;
      const [newAlert] = await db
        .insert(alerts)
        .values({
          tenantId: honeypot.tenantId,
          title: tripwire ? tripwire.alert.title : decoy ? decoy.alert.title : `[DECEPTION] Honeypot triggered: ${honeypot.name}`,
          description: tripwire ? tripwire.alert.description : decoy ? decoy.alert.description : `Trap "${honeypot.name}" (${honeypot.path || honeypot.tokenValue}) was accessed from ${sourceIp}. Attacker fingerprint: ${fingerprint}`,
          severity: severity as any,
          category: "intrusion",
          status: "new",
          iocs: tripwire
            ? { sourceIp, userAgent, fingerprint, trapPath: honeypot.path, tripwire: true, plantedIn: tripwire.plantedIn, visitor: tripwire.seen.visitor, visitorReason: tripwire.seen.reason }
            : decoy
            ? { sourceIp, agentDecoy: true, plantedIn: decoy.plantedIn, format: decoy.format, seenIn: decoy.seenIn }
            : { sourceIp, userAgent, fingerprint, trapPath: honeypot.path },
          threatScore: severity === "critical" ? 9.5 : severity === "high" ? 7.5 : 5.0,
        })
        .returning({ id: alerts.id });
      alertId = newAlert?.id || "";
    } catch (err: any) {
      log.error(`Failed to create deception alert: ${err?.message ?? String(err)}`, { stack: err?.stack });
    }
  }

  // 2. Log deception event
  try {
    await db.insert(deceptionEvents).values({
      tenantId: honeypot.tenantId,
      honeypotId: honeypot.id,
      eventType: honeypot.honeypotType === "honey_token" ? "token_used" : "http_request",
      sourceIp,
      sourcePort: String(req.socket?.remotePort || ""),
      userAgent,
      requestMethod: req.method,
      requestPath: req.path,
      requestBody: typeof req.body === "string"
        ? req.body.slice(0, 4096)
        : JSON.stringify(req.body || "").slice(0, 4096),
      requestHeaders: req.headers as any,
      attackerFingerprint: fingerprint,
      alertId,
      rawRequest: rawRequest.slice(0, 8192),
      isTest,
    });
  } catch (err: any) {
    log.error(`Failed to log deception event: ${err?.message ?? String(err)}`, { stack: err?.stack });
  }

  // 3. Increment trigger count & update lastTriggeredAt (skip for test events)
  if (!isTest) {
    try {
      await db
        .update(honeypots)
        .set({
          triggerCount: sql`${honeypots.triggerCount} + 1`,
          lastTriggeredAt: new Date(),
          updatedAt: new Date(),
        })
        .where(eq(honeypots.id, honeypot.id));
    } catch (err: any) {
      log.error(`Failed to update honeypot stats: ${err?.message ?? String(err)}`, { stack: err?.stack });
    }

    // 4. Broadcast via WebSocket
    try {
      wsManager.broadcastToTenant(honeypot.tenantId, "deception_trigger", {
        honeypotId: honeypot.id,
        honeypotName: honeypot.name,
        path: honeypot.path,
        sourceIp,
        userAgent,
        severity: honeypot.alertSeverity,
        alertId,
        timestamp: new Date().toISOString(),
      });
    } catch (err: any) {
      log.error(`WebSocket broadcast failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
    }
  }

  // 5. Send trap response to attacker (outside of error guard — must always respond)
  // skipResponse is set by the multi-tenant route handler, which sends the response itself.
  if (!skipResponse) {
    sendTrapResponse(res, honeypot);
  }
}

// ── Route registration ────────────────────────────────────────────────────────

// A honeypot path becomes an Express route pattern. Only a literal absolute path
// is safe: a wildcard/param/regex value ("*", "/api/(.*)", "/:x", "/{*splat}")
// would install a global catch-all affecting every tenant. The API layer already
// validates this, but guard here too so a value that reached the DB by any other
// means (older row, direct write) can never register a cross-tenant catch-all.
const LITERAL_PATH_RE = /^\/[A-Za-z0-9._~%\-\/]*$/;

// First-path-segments owned by the real application. A honeypot is registered via
// app.all(path, …) BEFORE registerRoutes(app) runs (server/index.ts), so Express —
// which matches layers in registration order — lets an earlier honeypot layer
// SHADOW the real handler for that path across EVERY tenant. A tenant-scoped admin
// creating a honeypot at e.g. "/api/cases" or "/api/auth/user" would therefore
// hijack that endpoint globally after the next restart (decoy 200 instead of the
// real, auth-gated handler → platform-wide outage / auth-surface break). Honeypots
// are meant to occupy DECOY paths (/admin, /.env, /wp-login.php), never the real
// API/asset namespace. Reject any path whose first segment collides with an
// application-owned root. Boundary-matched on the first segment so legitimate
// decoys like "/api-docs" (segment "api-docs", not "api") are still allowed.
const RESERVED_HONEYPOT_ROOTS = new Set([
  "api", "downloads", "assets", "ws", "health", "healthz", "metrics", "socket.io",
  // ACME HTTP-01 answers (server/routes/certificates.ts): a decoy here would
  // answer Let's Encrypt in their place and every renewal would fail.
  ".well-known",
]);

// First-path-segments owned by the SPA client router (client/src/App.tsx). The
// honeypot dispatcher is mounted BEFORE the SPA catch-all, so a honeypot on a real
// client route (/dashboard, /login lives at /, /offenses, …) would return the
// decoy instead of index.html for EVERY tenant and every visitor — a cross-tenant
// navigation/availability break. Reserve the whole SPA namespace so decoys can
// only occupy non-application paths (/.env, /wp-login.php, /admin, …). This list
// is kept in lockstep with App.tsx by a fail-closed CI gate
// (tests/deception-spa-reserved-roots.test.ts): a new SPA route not listed here
// fails the build. The built-in decoy paths are verified disjoint from this set.
const SPA_CLIENT_ROOTS = new Set([
  "access", "agent-detection-rules", "agent-groups", "agent-hub", "agent-identity", "agents", "ai-analyst", "ai-harness", "ai-models", "ai-settings",
  "ai-task-assignments", "api-documentation", "api-keys", "artifacts", "assets", "attack-chains",
  "attack-path", "backup-dashboard", "billing", "branding", "breach-calculator", "cases",
  "certificates", "cluster-management", "community-intel", "compliance", "correlation-rules", "custom-dashboards", "dark-web-monitoring",
  "dashboard", "dashboards", "data-export", "data-fields", "deception", "detection-content", "detection-rules", "detections",
  "edr-integrations",
  "entity-profiling", "executive-dashboard", "exql", "federated-search", "file-watch-sources", "fleet-dashboard", "fleet-health",
  "fleet-query", "help", "hunt-workbench", "integrations", "investigate", "ioc-enrichment", "ioc-management", "ip-access-rules",
  "license", "live-logs", "log-management", "log-pipeline-rules", "log-search", "log-simulator", "log-sources",
  "mfa-setup", "mitre-coverage", "mobile", "mobile-app", "mobile-install", "network-baseline",
  "network-flow", "network-hierarchy", "notebooks", "notifications", "observability", "offenses", "onboarding",
  "operations", "purple-team", "queue", "reference-sets", "retention-settings", "roi-dashboard", "roles", "saved-searches",
  "scheduled-reports", "security-audit-logs", "security-dashboard", "siem-alerts", "sigma-rules", "sla-config",
  "response", "soar-playbooks", "soc-command-center", "soc-metrics", "sso-config", "storage-settings", "supply-chain",
  "support", "suppression-rules", "system-health", "tenants", "threat-hunting", "threat-intel",
  "threat-rules", "ueba", "update-center", "users", "vulnerabilities", "vulnerability-overview", "zero-trust",
]);

// Exposed for the fail-closed drift gate (test reads these to compare against App.tsx).
export function _getReservedHoneypotRoots(): { api: string[]; spa: string[] } {
  return { api: [...RESERVED_HONEYPOT_ROOTS], spa: [...SPA_CLIENT_ROOTS] };
}

export function isReservedHoneypotPath(p: string | null | undefined): boolean {
  if (!p) return false;
  const norm = p.replace(/\/+$/, "") || "/";
  if (norm === "/") return true; // the SPA/root — never trap the whole site
  const seg = (norm.split("/")[1] ?? "").toLowerCase();
  return RESERVED_HONEYPOT_ROOTS.has(seg) || SPA_CLIENT_ROOTS.has(seg);
}

function registerHoneypotRoute(app: Express, honeypot: Honeypot): void {
  if (!honeypot.path || !honeypot.isActive) return;
  if (!LITERAL_PATH_RE.test(honeypot.path)) {
    log.warn(`Refusing to register honeypot route with non-literal path: ${JSON.stringify(honeypot.path)} (${honeypot.name})`);
    return;
  }
  if (isReservedHoneypotPath(honeypot.path)) {
    log.warn(`Refusing to register honeypot route on reserved application path: ${JSON.stringify(honeypot.path)} (${honeypot.name}) — would shadow real routes for all tenants`);
    return;
  }

  const meta = { honeypotId: honeypot.id, tenantId: honeypot.tenantId };

  // Add/refresh this honeypot's active meta for the path (dedup so a re-register
  // can't create two entries for the same honeypot).
  const existingMetas = activeRoutes.get(honeypot.path);
  if (existingMetas) {
    if (!existingMetas.some(m => m.honeypotId === honeypot.id)) existingMetas.push(meta);
  } else {
    activeRoutes.set(honeypot.path, [meta]);
  }

  // Handling is done by the single mountHoneypotDispatcher() middleware, which
  // consults activeRoutes at request time — no per-path Express layer is registered
  // here anymore (see the dispatcher below for why the old app.all approach was dead).
  registeredExpressPaths.add(honeypot.path);
  log.info(`Registered trap: ${honeypot.path} (${honeypot.name})`);
}

// Single request-time dispatcher for ALL honeypot paths. It consults the mutable
// `activeRoutes` map instead of a per-path Express layer, so it is INDEPENDENT of
// Express's registration-order matching. The previous design registered a per-path
// `app.all(path, …)` layer inside registerHoneypotRoute, but those layers were
// appended AFTER the terminal SPA catch-all (`app.use("*")`): built-in traps because
// initDeceptionEngine runs async and unawaited, custom traps because they are created
// at runtime long after boot. Express matches layers in registration order and the
// catch-all matched first, so every honeypot HTTP trap was DEAD — no event, no alert,
// no triggerCount. Mounting one dispatcher early (before the catch-all) fixes both.
// Deterministically pick the ONE honeypot a shared-path hit is attributed to.
// Built-in scan-bait paths are platform-owned, so the PLATFORM_TENANT_ID trap wins
// (a probe → one platform-level detection, never an arbitrary customer's). Custom
// paths are single-owner (collision guard). The (tenantId, id) sort makes selection
// reproducible and independent of DB row order. Pure + exported for unit testing.
export function selectAttributionHoneypot<T extends { tenantId: string; id: string }>(candidates: T[]): T | undefined {
  if (!candidates.length) return undefined;
  const ordered = [...candidates].sort((a, b) =>
    a.tenantId < b.tenantId ? -1 : a.tenantId > b.tenantId ? 1 : (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  return ordered.find((h) => h.tenantId === PLATFORM_TENANT_ID) ?? ordered[0];
}

async function honeypotDispatch(req: Request, res: Response): Promise<void> {
  const metas = activeRoutes.get(req.path);
  if (!metas || metas.length === 0) {
    res.status(404).json({ message: "Not found" });
    return;
  }

  // Re-fetch all active honeypots for this path (isActive may have changed)
  const honeypotIds = metas.map(m => m.honeypotId);
  let activeHps: Honeypot[] = [];
  try {
    const rows = await db
      .select()
      .from(honeypots)
      .where(and(
        honeypotIds.length === 1
          ? eq(honeypots.id, honeypotIds[0])
          : sql`${honeypots.id} = ANY(ARRAY[${sql.join(honeypotIds.map(id => sql`${id}`), sql`, `)}]::text[])`,
        eq(honeypots.isActive, true),
      ));
    activeHps = rows;
  } catch {
    // Silently fall through
  }

  if (activeHps.length === 0) {
    res.status(404).json({ message: "Not found" });
    return;
  }

  // Attribution: record the hit against exactly ONE honeypot, deterministically.
  //  - Built-in scan-bait paths (/.env, /admin, …) are platform-owned, so prefer
  //    the PLATFORM_TENANT_ID trap — a shared-origin probe becomes a single
  //    platform-level detection, never an arbitrary customer's (fixes the old
  //    "random SOC gets the alert, everyone else silently misses it").
  //  - Custom paths are single-owner (collision guard), so there is one honeypot.
  //  - Sort by (tenantId, id) as a stable tiebreak so selection is reproducible and
  //    never depends on DB row order. Plus a per-(sourceIp,path) dedup so a flood
  //    can't amplify writes.
  const chosen = selectAttributionHoneypot(activeHps)!;
  const sourceIp = req.ip || req.socket?.remoteAddress || "unknown";
  if (!decoyHitSeen(sourceIp, req.path)) {
    handleTrapTriggered(req, res, chosen, false, true).catch(() => {});
  }
  // Always send a decoy response (looks live to the attacker even when deduped).
  sendTrapResponse(res, chosen);
}

// Mount the honeypot dispatcher. MUST be called at boot BEFORE registerRoutes(app)
// and the SPA catch-all so decoy paths are intercepted first. It only intercepts
// paths present in `activeRoutes` — which registerHoneypotRoute never populates with a
// reserved/application path (see RESERVED_HONEYPOT_ROOTS + isReservedHoneypotPath) — so
// it can never shadow a real API/asset route. Cheap: one Map.has() per request.
export function mountHoneypotDispatcher(app: Express): void {
  app.use((req: Request, res: Response, next: NextFunction) => {
    if (!activeRoutes.has(req.path)) { next(); return; }
    honeypotDispatch(req, res).catch(() => { if (!res.headersSent) next(); });
  });
  log.info("Honeypot dispatcher mounted (pre-catch-all)");
}

// ── Cross-worker route propagation ───────────────────────────────────────────
//
// `activeRoutes` is PROCESS-LOCAL, and the dispatcher above decides whether to
// trap a request purely from it. It is filled at boot by initDeceptionEngine and
// thereafter only in whichever worker happened to serve the write — but
// production runs one Express server per CPU (up to CLUSTER_WORKERS_MAX, default
// 8) with the kernel load-balancing connections across them.
//
// So a newly created or re-pathed trap lived on exactly ONE worker. An attacker
// touching it landed on that worker with probability 1/N — on a default 8-worker
// box a canary fired on 12.5% of touches, and the other 7/8 fell through to the
// SPA catch-all: HTTP 200, no deception_events row, no alert, no broadcast, no
// triggerCount. The UI reported the honeypot `isActive: true` throughout. A
// careful adversary touches a canary once, so in practice it simply never fired.
//
// The asymmetry made it worse: honeypotDispatch re-queries the DB and can turn a
// stale-ACTIVE entry off, so DEACTIVATION was already cluster-safe while CREATION
// was not — exactly backwards for a detection control.
//
// Fixed the way this codebase already fixes this class (cluster.ts's
// LICENSE_CACHE_INVALIDATE): the worker that mutates a honeypot asks the primary
// to fan a reload out to every worker, and each worker re-reads the active traps
// from the DB — the same query initDeceptionEngine runs at boot.

/**
 * Re-read every active trap from the DB into THIS worker's route registry.
 *
 * Deliberately does only the route load — not initDeceptionEngine, which also
 * issues DDL and runs seeding/migration and must stay a boot-time operation.
 */
export async function reloadActiveRoutes(reason = "reloaded"): Promise<void> {
  if (!_app) return;
  try {
    const active = await db
      .select()
      .from(honeypots)
      .where(
        and(
          eq(honeypots.isActive, true),
          sql`${honeypots.path} IS NOT NULL`,
          // Agent-planted decoys (agent://host/port, agent-canary://…) are
          // never HTTP-routable; with no ORDER BY they filled the 500-row
          // quota and pushed real traps out non-deterministically.
          sql`${honeypots.path} NOT LIKE 'agent://%' AND ${honeypots.path} NOT LIKE 'agent-canary://%'`,
        ),
      )
      .orderBy(honeypots.createdAt)
      .limit(500);

    // Rebuild from the DB rather than patching, so a worker that missed an
    // earlier message still converges on the correct set.
    activeRoutes.clear();
    for (const hp of active) {
      registerHoneypotRoute(_app, hp);
    }
    log.info(`Deception engine ${reason} — ${active.length} trap(s) active`);
  } catch (err: any) {
    const _cause = (err as any)?.cause?.message ?? '';
    log.error(`Failed to load active honeypots: ${err?.message ?? String(err)}${_cause ? ` | cause: ${_cause}` : ''}`, { stack: err?.stack });
  }
}

/**
 * Tell every OTHER worker to reload its route registry. Called after any mutation
 * that changes which paths are trapped. A no-op outside cluster mode, where the
 * local mutation is already the whole story.
 */
function broadcastRouteInvalidation(): void {
  try { process.send?.({ type: "DECEPTION_ROUTES_INVALIDATE" }); } catch { /* not in cluster */ }
}

// Honey tokens have NO route, so broadcastRouteInvalidation/reloadActiveRoutes
// (which only load path-bearing honeypots) never touch the token cache. That cache
// is otherwise refreshed only every 120s (startHoneyTokenScanner) and per node — so
// a JUST-planted honey token was scanned by nobody until the next tick: an attacker
// who already holds the bait and uses it within that window trips a silent canary
// (no alert), and in cluster mode other workers stayed blind even longer. Refresh
// this node immediately and fan the same refresh out to every other worker, mirroring
// the route-invalidation path — so a newly created/updated token is armed at once.
export async function refreshAndBroadcastHoneyTokens(): Promise<void> {
  // Kick the local refresh and the cross-worker fan-out, then await the LOCAL
  // refresh so a caller that awaits us (createHoneypot) guarantees this node's cache
  // is armed before it returns the 201 — no create/use race on the origin worker.
  const local = refreshHoneyTokenCache();
  try { process.send?.({ type: "DECEPTION_TOKENS_INVALIDATE" }); } catch { /* not in cluster */ }
  await local;
}

// Worker side: the primary fans the invalidation out here.
if (typeof process !== "undefined" && process.on) {
  process.on("message", (msg: any) => {
    if (msg?.type === "DECEPTION_ROUTES_INVALIDATE") {
      reloadActiveRoutes().catch((e: any) =>
        log.error(`Honeypot route reload failed: ${e?.message ?? String(e)}`));
    } else if (msg?.type === "DECEPTION_TOKENS_INVALIDATE") {
      refreshHoneyTokenCache().catch((e: any) =>
        log.error(`Honey-token cache reload failed: ${e?.message ?? String(e)}`));
    }
  });
}

// ── Public API ────────────────────────────────────────────────────────────────

let _app: Express | null = null;

/**
 * Reconcile the in-memory live-route registry with a honeypot's current DB row
 * after an update (reactivation or path change). The PATCH route previously only
 * wired the deactivation case, so:
 *   - reactivating a honeypot left it out of activeRoutes → the trap 404'd and
 *     fired no events despite showing isActive=true; and
 *   - changing a honeypot's path left the OLD path's meta live and never
 *     registered the new path.
 * This drops the honeypot's meta from EVERY path (clearing a stale/old path),
 * then re-registers it at its current path if it's active. registerHoneypotRoute
 * only adds a second Express handler via registeredExpressPaths guard, so this is
 * safe to call repeatedly.
 */
export function reconcileHoneypotRoute(honeypot: Honeypot): void {
  if (!_app) return;
  for (const [path, metas] of Array.from(activeRoutes.entries())) {
    const remaining = metas.filter(m => m.honeypotId !== honeypot.id);
    if (remaining.length !== metas.length) {
      if (remaining.length === 0) activeRoutes.delete(path);
      else activeRoutes.set(path, remaining);
    }
  }
  registerHoneypotRoute(_app, honeypot);
  broadcastRouteInvalidation();
  // A token's VALUE or active state may have changed on this update; re-arm the
  // scan cache cluster-wide so the confirm path matches the new value at once.
  if (honeypot.honeypotType === "honey_token") void refreshAndBroadcastHoneyTokens();
}

/**
 * ensureDeceptionTables — the ONE definition of the deception tables.
 *
 * honeypots and deception_events are boot-created (they are listed in
 * BOOT_CREATED_TABLES in drizzle.config.ts and therefore excluded from
 * `drizzle-kit push`), so a database that has never had the server boot
 * against it does not have them. Tests that drive the deception engine on a
 * db:push-only database must call this first.
 *
 * It is exported so those tests read the real DDL instead of keeping a copy:
 * a copy in tests/honey-token-immediate-arming.test.ts had already drifted,
 * missing active_content_approved, so whichever test happened to run first on
 * a fresh database decided whether that NOT NULL column existed at all.
 */
export async function ensureDeceptionTables(): Promise<void> {
  // CREATE TABLE IF NOT EXISTS is idempotent in Postgres; every worker
  // runs it so a fresh DB is correctly populated regardless of which
  // worker happens to come up first. The earlier "gate DDL to worker 1"
  // optimisation produced a race: workers 2-4 would query the honeypots
  // table BEFORE worker 1 finished the CREATE TABLE, surfacing as
  // `relation "honeypots" does not exist` in the startup log. The NOTICE
  // chatter from parallel CREATE TABLE IF NOT EXISTS calls is harmless.
  try {
    await db.execute(sql`
      CREATE TABLE IF NOT EXISTS honeypots (
        id VARCHAR PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id VARCHAR NOT NULL,
        name TEXT NOT NULL,
        description TEXT,
        honeypot_type TEXT NOT NULL DEFAULT 'http_endpoint',
        path TEXT,
        token_value TEXT,
        is_active BOOLEAN DEFAULT TRUE,
        trigger_count INTEGER DEFAULT 0,
        last_triggered_at TIMESTAMP,
        alert_severity TEXT NOT NULL DEFAULT 'critical',
        response_template TEXT,
        active_content_approved BOOLEAN NOT NULL DEFAULT FALSE,
        metadata JSONB,
        created_by VARCHAR,
        created_at TIMESTAMP DEFAULT NOW(),
        updated_at TIMESTAMP DEFAULT NOW()
      )
    `);
    // Additive migration for deployments whose honeypots table predates the
    // column. It defaults FALSE, so a pre-existing tenant-authored text/html
    // decoy is served as text/plain until a superadmin re-saves it — the safe
    // direction, since the sandbox CSP that used to contain it is gone.
    await db.execute(sql`ALTER TABLE honeypots ADD COLUMN IF NOT EXISTS active_content_approved BOOLEAN NOT NULL DEFAULT FALSE`);
    // (tenant, path) is the identity recordAgentDecoyEvent's find-or-create
    // relies on; the comment there claimed a unique path, the DDL never had one,
    // so a race or a varying hostname created duplicate rows without bound.
    // Best-effort: an existing deployment with duplicates keeps working and is
    // told once.
    await db.execute(sql`CREATE UNIQUE INDEX IF NOT EXISTS honeypots_tenant_path_uq ON honeypots (tenant_id, path) WHERE path IS NOT NULL`)
      .catch((e: any) => log.warn(`honeypots (tenant_id, path) unique index not created — duplicate rows exist: ${e?.message ?? String(e)}`));
    await db.execute(sql`
      CREATE TABLE IF NOT EXISTS deception_events (
        id VARCHAR PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id VARCHAR NOT NULL,
        honeypot_id VARCHAR NOT NULL,
        event_type TEXT NOT NULL DEFAULT 'http_request',
        source_ip TEXT,
        source_port TEXT,
        user_agent TEXT,
        request_method TEXT,
        request_path TEXT,
        request_body TEXT,
        request_headers JSONB,
        token_value TEXT,
        attacker_fingerprint TEXT,
        geo_country TEXT,
        geo_city TEXT,
        is_tor BOOLEAN DEFAULT FALSE,
        is_vpn BOOLEAN DEFAULT FALSE,
        is_proxy BOOLEAN DEFAULT FALSE,
        alert_id VARCHAR,
        raw_request TEXT,
        is_test BOOLEAN DEFAULT FALSE,
        created_at TIMESTAMP DEFAULT NOW()
      )
    `);
    // Create indexes (ignore errors if already exist)
    for (const ddl of [
      `CREATE INDEX IF NOT EXISTS idx_honeypots_tenant ON honeypots(tenant_id)`,
      `CREATE INDEX IF NOT EXISTS idx_honeypots_path ON honeypots(path)`,
      `CREATE INDEX IF NOT EXISTS idx_honeypots_active ON honeypots(is_active)`,
      // Declared on the pgTable above and never created — the DDL list here is
      // what actually applies, and this one was simply missed.
      `CREATE INDEX IF NOT EXISTS idx_honeypots_type ON honeypots(honeypot_type)`,
      `CREATE INDEX IF NOT EXISTS idx_deception_events_tenant ON deception_events(tenant_id)`,
      `CREATE INDEX IF NOT EXISTS idx_deception_events_honeypot ON deception_events(honeypot_id)`,
      `CREATE INDEX IF NOT EXISTS idx_deception_events_source_ip ON deception_events(source_ip)`,
      `CREATE INDEX IF NOT EXISTS idx_deception_events_created_at ON deception_events(created_at)`,
    ]) {
      await db.execute(sql.raw(ddl)).catch(() => {});
    }
  } catch (err: any) {
    log.warn(`Table creation skipped (may already exist): ${err?.message ?? String(err)}`, { stack: err?.stack });
  }
}

/**
 * initDeceptionEngine — registers all active honeypots from DB and seeds
 * built-in traps for any tenant that has none yet.
 * Call this BEFORE registerRoutes() in server/index.ts.
 */
export async function initDeceptionEngine(app: Express): Promise<void> {
  _app = app;

  await ensureDeceptionTables();

  // Seed built-in traps ONCE under the platform tenant, and idempotently retire the
  // legacy per-tenant system-seeded copies so a shared-origin scan-bait probe
  // produces a single platform-level detection (not an arbitrary tenant's). Only
  // the platform build-in leader runs the migration so N workers don't race.
  try {
    if (workerId() <= 1) {
      // (a) De-dup migration (non-destructive): deactivate legacy built-in traps
      // that were SYSTEM-seeded for a non-platform tenant. Tenant-CUSTOMIZED decoys
      // on a built-in path (createdBy != 'system') are left untouched — a tenant who
      // deliberately edited their /.env decoy keeps it and its own attribution.
      // Idempotent: once flipped inactive, the WHERE matches nothing on re-run.
      const migrated = await db
        .update(honeypots)
        .set({ isActive: false, updatedAt: new Date() })
        .where(and(
          eq(honeypots.isActive, true),
          eq(honeypots.createdBy, "system"),
          ne(honeypots.tenantId, PLATFORM_TENANT_ID),
          inArray(honeypots.path, [...BUILT_IN_TRAP_PATHS]),
        ))
        .returning({ id: honeypots.id });
      if (migrated.length > 0) {
        log.info(`Retired ${migrated.length} legacy per-tenant built-in trap(s) — built-ins are now platform-owned`);
      }

      // (b) Seed the platform-owned built-in set if absent.
      const existingPlatform = await db
        .select({ path: honeypots.path })
        .from(honeypots)
        .where(and(
          eq(honeypots.tenantId, PLATFORM_TENANT_ID),
          eq(honeypots.createdBy, "system"),
          inArray(honeypots.path, [...BUILT_IN_TRAP_PATHS]),
        ));
      const havePaths = new Set(existingPlatform.map((r: { path: string | null }) => r.path));
      const missing = BUILT_IN_TRAPS.filter((t) => !havePaths.has(t.path));
      if (missing.length > 0) {
        log.info(`Seeding ${missing.length} platform-owned built-in trap(s)`);
        await db.insert(honeypots)
          .values(missing.map((trap) => ({
            tenantId: PLATFORM_TENANT_ID,
            ...trap,
            createdBy: "system",
            // Built-ins are platform-owned and authored in this source file, not
            // by any tenant — the Fake Admin Login is text/html and must keep
            // rendering as a login page. This is the seeder, not request input.
            activeContentApproved: trapContentTypeIsActive(
              (JSON.parse(trap.responseTemplate) as { contentType?: string }).contentType,
            ),
          })))
          .onConflictDoNothing();
      }
    }
  } catch (err: any) {
    log.warn(`Trap seeding/migration error (non-fatal): ${err?.message ?? String(err)}`, { stack: err?.stack });
  }

  // Load all active HTTP-style honeypots and register routes.
  await reloadActiveRoutes("initialized");
}

// ── CRUD operations ───────────────────────────────────────────────────────────

// Cross-tenant custom-path collision guard. The dispatcher's activeRoutes map is
// keyed purely by path (global, no tenant dimension), so if tenant B registers a
// custom honeypot on a path tenant A already occupies, B's row can shadow A's —
// serving B's responseTemplate and mis-attributing A's trap hits to B (a
// cross-tenant hijack/suppression of A's decoy). Refuses a custom path that a
// DIFFERENT tenant already has an active honeypot on. Built-in standard decoy
// paths (/.env, /admin, …) are exempt — they are platform-owned scan-bait, and a
// tenant may still plant its own custom decoy on such a path. Throws
// HONEYPOT_PATH_TAKEN (routes map it to 409). Shared by create and the
// path-changing PATCH.
export async function assertHoneypotPathAvailable(path: string | null | undefined, tenantId: string): Promise<void> {
  if (!path || BUILT_IN_TRAP_PATHS.has(path)) return;
  const conflict = await db
    .select({ tenantId: honeypots.tenantId })
    .from(honeypots)
    .where(and(
      eq(honeypots.path, path),
      eq(honeypots.isActive, true),
      ne(honeypots.tenantId, tenantId),
    ))
    .limit(1);
  if (conflict.length > 0) {
    throw Object.assign(
      new Error("This decoy path is already in use by another tenant; choose a different path"),
      { code: "HONEYPOT_PATH_TAKEN" },
    );
  }
}

export async function createHoneypot(data: {
  tenantId: string;
  name: string;
  description?: string;
  honeypotType: Honeypot["honeypotType"];
  path?: string;
  tokenValue?: string;
  alertSeverity?: Honeypot["alertSeverity"];
  responseTemplate?: string;
  metadata?: any;
  createdBy?: string;
  /**
   * Whether this decoy may serve a script-capable content type (text/html, xml).
   * The CALLER is responsible for having established a superadmin author — see
   * deceptionRoutes. It is never taken from request input, and it defaults to
   * false, so forgetting it degrades the decoy to text/plain rather than opening
   * the shared origin.
   */
  activeContentApproved?: boolean;
}): Promise<Honeypot> {
  // Cross-tenant custom-path collision guard (see assertHoneypotPathAvailable).
  await assertHoneypotPathAvailable(data.path, data.tenantId);

  // Normalize the honey-token value at write time. The scanner cache trims the token
  // (refreshHoneyTokenCache) but checkHoneyToken's confirmation query matches the raw DB
  // value exactly, so a token stored with surrounding whitespace (realistic copy-paste
  // input) would be scanned as its trimmed form yet never confirm — a tripped token that
  // silently fires no alert. Trim on write so both paths see the same value.
  const [hp] = await db
    .insert(honeypots)
    .values({
      ...data,
      tokenValue: typeof data.tokenValue === "string" ? data.tokenValue.trim() : data.tokenValue,
      activeContentApproved: data.activeContentApproved === true,
      isActive: true,
    })
    .returning();

  if (_app && hp.path && hp.isActive) {
    registerHoneypotRoute(_app, hp);
  }
  // A trap that only exists on this worker fires on 1/N of touches.
  broadcastRouteInvalidation();
  // A honey token has no route, so the line above never arms it. Arm the scan
  // cache immediately (this node + every worker) instead of waiting up to 120s for
  // the next refresh tick — otherwise a token used right after planting fires nothing.
  if (hp.honeypotType === "honey_token") await refreshAndBroadcastHoneyTokens();
  return hp;
}

export async function deactivateHoneypot(id: string, tenantId?: string): Promise<void> {
  const whereClause = tenantId
    ? and(eq(honeypots.id, id), eq(honeypots.tenantId, tenantId))
    : eq(honeypots.id, id);
  const [hp] = await db
    .update(honeypots)
    .set({ isActive: false, updatedAt: new Date() })
    .where(whereClause)
    .returning();

  if (hp?.path) {
    const remaining = (activeRoutes.get(hp.path) ?? []).filter(m => m.honeypotId !== hp.id);
    if (remaining.length === 0) {
      activeRoutes.delete(hp.path);
    } else {
      activeRoutes.set(hp.path, remaining);
    }
    log.info(`Deactivated trap: ${hp.path}`);
  }
  broadcastRouteInvalidation();
  // Drop a deactivated token from the scan cache promptly (only ACTIVE tokens are
  // cached), cluster-wide — so a retired canary stops confirming on the next hit.
  if (hp?.honeypotType === "honey_token") void refreshAndBroadcastHoneyTokens();
}

export async function getHoneypotStats(tenantId: string): Promise<{
  totalHoneypots: number;
  activeHoneypots: number;
  totalTriggers: number;
  triggersToday: number;
  triggersThisWeek: number;
  uniqueAttackerIps: number;
  topTriggeredHoneypot: { name: string; triggerCount: number } | null;
  recentEvents: DeceptionEvent[];
}> {
  const now = new Date();
  const todayStart = new Date(now);
  todayStart.setHours(0, 0, 0, 0);
  const weekStart = new Date(now.getTime() - 7 * 24 * 60 * 60 * 1000);

  const [allHoneypots, todayEvents, weekEvents, recentEvents] = await Promise.all([
    db.select().from(honeypots).where(eq(honeypots.tenantId, tenantId)),
    db
      .select({ count: count() })
      .from(deceptionEvents)
      .where(
        and(
          eq(deceptionEvents.tenantId, tenantId),
          gte(deceptionEvents.createdAt, todayStart),
          eq(deceptionEvents.isTest, false),
        ),
      ),
    // Aggregate in SQL — the old code fetched EVERY week event into Node to
    // compute a distinct-IP set and a count. deception_events is attacker-
    // inflatable (unauthenticated decoy hits), so a busy week could OOM the
    // process on any /api/deception/stats call. COUNT(DISTINCT …)+COUNT(*) instead.
    db
      .select({
        uniqueIps: sql<number>`count(distinct ${deceptionEvents.sourceIp})`,
        total: count(),
      })
      .from(deceptionEvents)
      .where(
        and(
          eq(deceptionEvents.tenantId, tenantId),
          gte(deceptionEvents.createdAt, weekStart),
          eq(deceptionEvents.isTest, false),
        ),
      ),
    db
      .select()
      .from(deceptionEvents)
      .where(eq(deceptionEvents.tenantId, tenantId))
      .orderBy(desc(deceptionEvents.createdAt))
      .limit(20),
  ]);

  const uniqueIps = Number((weekEvents as any[])[0]?.uniqueIps ?? 0);
  const weekTriggerCount = Number((weekEvents as any[])[0]?.total ?? 0);
  const activeHoneypots = allHoneypots.filter((h: Honeypot) => h.isActive);
  const totalTriggers = allHoneypots.reduce((s: number, h: Honeypot) => s + (h.triggerCount || 0), 0);
  const top = allHoneypots.sort((a: Honeypot, b: Honeypot) => (b.triggerCount || 0) - (a.triggerCount || 0))[0];

  return {
    totalHoneypots: allHoneypots.length,
    activeHoneypots: activeHoneypots.length,
    totalTriggers,
    triggersToday: Number(todayEvents[0]?.count ?? 0),
    triggersThisWeek: weekTriggerCount,
    uniqueAttackerIps: uniqueIps,
    topTriggeredHoneypot: top
      ? { name: top.name, triggerCount: top.triggerCount || 0 }
      : null,
    recentEvents,
  };
}

// ── Honey-token flush-path scanning (the wiring that makes tokens actually fire) ─
//
// A honey token is a planted fake secret; its VALUE appearing in any log means an
// attacker is using the bait. checkHoneyToken() confirms + alerts, but nothing
// called it — so tokens were inert. This per-node cache lets the ingest flush path
// scan each log cheaply (in-memory substring check) and only hit the DB/alert on a
// real match. Empty by default (no tokens) → scan is a strict no-op.
type HoneyTokenEntry = { lower: string; original: string };
const honeyTokenCache: Map<string, HoneyTokenEntry[]> = new Map();
const HONEY_TOKEN_MIN_LEN = 6; // shorter values would false-match ordinary log text

/** Pure: return the matching token's original value, or null. Exported for tests. */
export function findHoneyTokenHit(haystackLower: string, tokens: HoneyTokenEntry[]): string | null {
  if (!haystackLower) return null;
  for (const t of tokens) if (t.lower && haystackLower.includes(t.lower)) return t.original;
  return null;
}

/** Rebuild the active honey-token cache from the DB (per node). */
export async function refreshHoneyTokenCache(): Promise<void> {
  try {
    const rows = await db
      .select({ tenantId: honeypots.tenantId, tokenValue: honeypots.tokenValue })
      .from(honeypots)
      .where(and(eq(honeypots.honeypotType, "honey_token"), eq(honeypots.isActive, true)));
    const next = new Map<string, HoneyTokenEntry[]>();
    for (const r of rows as Array<{ tenantId: string | null; tokenValue: string | null }>) {
      const val = String(r.tokenValue ?? "").trim();
      const tenant = r.tenantId;
      if (!tenant || val.length < HONEY_TOKEN_MIN_LEN) continue;
      let arr = next.get(tenant);
      if (!arr) { arr = []; next.set(tenant, arr); }
      arr.push({ lower: val.toLowerCase(), original: val });
    }
    honeyTokenCache.clear();
    for (const [k, v] of next) honeyTokenCache.set(k, v);
  } catch (err: any) {
    log.warn(`refreshHoneyTokenCache failed: ${err?.message ?? String(err)}`);
  }
}

/** Test hook: replace the live cache. */
export function __setHoneyTokenCacheForTests(entries: Map<string, HoneyTokenEntry[]>): void {
  honeyTokenCache.clear();
  for (const [k, v] of entries) honeyTokenCache.set(k, v);
}

/** Test hook: read the live cache (used to assert immediate arming on create). */
export function __getHoneyTokenCacheForTests(): Map<string, HoneyTokenEntry[]> {
  return new Map(honeyTokenCache);
}

/**
 * Scan a single ingested log for honey-token use. Sync in-memory check; only a
 * real hit fires checkHoneyToken (DB confirm + alert), asynchronously. Called
 * from the correlation flush path per log — guarded so tenants without tokens
 * pay nothing.
 */
export function scanLogForHoneyTokens(logEntry: any): void {
  const tenant = logEntry?.tenantId;
  if (!tenant) return;
  const tokens = honeyTokenCache.get(tenant);
  if (!tokens || tokens.length === 0) return;
  let hay = String(logEntry.message ?? "");
  if (logEntry.user) hay += " " + String(logEntry.user);
  const rp = logEntry.rawPayload ?? logEntry.normalizedPayload;
  if (rp) { try { hay += " " + (typeof rp === "string" ? rp : JSON.stringify(rp)); } catch { /* ignore */ } }
  if (hay.length > 65_536) hay = hay.slice(0, 65_536);
  const hit = findHoneyTokenHit(hay.toLowerCase(), tokens);
  if (hit) {
    // Same (source, token) dedup window the HTTP traps get: a leaked canary
    // sprayed into URL paths otherwise produced one critical alert per access-
    // log line during ingest.
    if (decoyHitSeen(String(logEntry.sourceIp || "unknown"), `token:${tenant}:${hit.slice(0, 64)}`)) return;
    const seenIn = [logEntry.source ? String(logEntry.source) : "", logEntry.user ? `user ${String(logEntry.user)}` : ""].filter(Boolean).join(", ");
    checkHoneyToken(hit, {
      tenantId: tenant,
      sourceIp: logEntry.sourceIp || undefined,
      requestPath: logEntry.url || undefined,
      seenIn: seenIn || undefined,
    }).catch(() => { /* best-effort; never break ingest */ });
  }
}

let _honeyTokenTimer: NodeJS.Timeout | null = null;
export function startHoneyTokenScanner(intervalMs = 120_000): void {
  if (_honeyTokenTimer) return;
  void refreshHoneyTokenCache();
  _honeyTokenTimer = setInterval(() => void refreshHoneyTokenCache(), intervalMs);
  _honeyTokenTimer.unref?.();
}
export function stopHoneyTokenScanner(): void {
  if (_honeyTokenTimer) { clearInterval(_honeyTokenTimer); _honeyTokenTimer = null; }
}

/**
 * checkHoneyToken — call this from any auth/log pipeline to detect honey token use.
 * If the value matches a honey token honeypot, logs a deception event and fires an alert.
 */
export async function checkHoneyToken(
  tokenValue: string,
  context: {
    tenantId: string;
    sourceIp?: string;
    userAgent?: string;
    requestPath?: string;
    requestMethod?: string;
    /** The log the value turned up in — its source and user — for the alert. */
    seenIn?: string;
  },
): Promise<boolean> {
  if (!tokenValue) return false;

  try {
    const rows = await db
      .select()
      .from(honeypots)
      .where(
        and(
          eq(honeypots.tenantId, context.tenantId),
          eq(honeypots.tokenValue, tokenValue),
          eq(honeypots.isActive, true),
          eq(honeypots.honeypotType, "honey_token"),
        ),
      )
      .limit(1);

    if (rows.length === 0) return false;

    const hp = rows[0];
    const fakeReq = {
      headers: { "user-agent": context.userAgent || "", "x-forwarded-for": context.sourceIp || "" },
      socket: { remoteAddress: context.sourceIp, remotePort: 0 },
      method: context.requestMethod || "GET",
      path: context.requestPath || "/",
      body: "",
    } as unknown as Request;
    if (context.seenIn) (fakeReq as any).exsiemSeenIn = context.seenIn;

    const fakeRes = {
      setHeader: () => {},
      status: () => fakeRes,
      send: () => {},
      json: () => {},
    } as unknown as Response;

    await handleTrapTriggered(fakeReq, fakeRes, hp);
    return true;
  } catch (err: any) {
    log.error(`checkHoneyToken error: ${err?.message ?? String(err)}`, { stack: err?.stack });
    return false;
  }
}

/**
 * recordAgentDecoyEvent — bridge for endpoint-planted decoys (agent/exsiem-decoy.js).
 *
 * The agent runs decoy TCP listeners and canary files ON the monitored hosts and
 * forwards a hit as an ordinary log (source "decoy", category "deception"). This
 * function turns that log into the SAME deception outcome a server-side trap
 * produces: the endpoint trap is registered once as a honeypot row — so it appears
 * in the Deception dashboard and its triggerCount accrues — and every hit runs the
 * shared handleTrapTriggered path (critical alert, deception_events row, WebSocket
 * broadcast). Called from the agent-log ingest path; never throws into ingest.
 *
 * The honeypot row is keyed on a synthetic, stable path so repeat hits on the same
 * endpoint trap accrue to one row rather than spawning duplicates:
 *   agent://<hostname>/<port>         for a decoy service listener
 *   agent-canary://<hostname>/<file>  for a canary file
 */
export async function recordAgentDecoyEvent(entry: {
  tenantId: string;
  hostname?: string | null;
  decoy: {
    kind?: string;
    name?: string;
    port?: number;
    persona?: string;
    path?: string;
    change?: string;
    sourceIp?: string;
    sourcePort?: number;
    capture?: string;
    mitre?: string;
    suppressedSinceLast?: number;
  };
}): Promise<boolean> {
  const d = entry?.decoy;
  if (!entry?.tenantId || !d) return false;
  try {
    const host = String(entry.hostname || "unknown-host").slice(0, 200);
    const isCanary = d.kind === "canary_file";
    const syntheticPath = isCanary
      ? `agent-canary://${host}/${String(d.path || d.name || "canary").slice(0, 300)}`
      : `agent://${host}/${String(d.port ?? d.name ?? "decoy").slice(0, 60)}`;
    const hpType: Honeypot["honeypotType"] = isCanary ? "canary_file" : "fake_service";
    const name = d.name || (isCanary ? `Canary ${d.path}` : `Decoy ${d.persona ?? "service"} :${d.port}`);

    // Find-or-create the honeypot row for this endpoint trap (path is the key).
    // The unique surface is (tenant, path); a race on first hit can insert twice,
    // so we re-select and take the first — both point at the same trap.
    let [hp] = await db
      .select()
      .from(honeypots)
      .where(and(
        eq(honeypots.tenantId, entry.tenantId),
        eq(honeypots.path, syntheticPath),
        eq(honeypots.honeypotType, hpType),
      ))
      .limit(1);

    if (!hp) {
      try {
        [hp] = await db
          .insert(honeypots)
          .values({
            tenantId: entry.tenantId,
            name: name.slice(0, 200),
            description: `Endpoint decoy planted by the ExSIEM agent on ${host}` +
              (isCanary ? ` (canary file ${d.path})` : ` (${d.persona ?? "service"} listener on port ${d.port})`),
            honeypotType: hpType,
            path: syntheticPath,
            alertSeverity: "critical",
            isActive: true,
            createdBy: "agent",
            metadata: { origin: "agent", host, port: d.port, persona: d.persona, mitre: d.mitre },
          })
          .returning();
      } catch {
        // Concurrent insert won the unique path — re-select it.
        [hp] = await db
          .select()
          .from(honeypots)
          .where(and(eq(honeypots.tenantId, entry.tenantId), eq(honeypots.path, syntheticPath)))
          .limit(1);
      }
    }
    if (!hp) return false;

    // Build the attacker-facing request context from the decoy metadata, then run
    // the same trigger path as a server trap. skipResponse: there is no live
    // socket to answer — the agent already handled the wire.
    const capture = String(d.capture || "").slice(0, 4096);
    // Every field here is agent-supplied and lands in alerts / deception_events.
    const clip = (v: unknown, n: number) => String(v ?? "").replace(/[\u0000-\u001f\u007f]/g, " ").slice(0, n);
    const srcIp = clip(d.sourceIp || "unknown", 64);
    const fakeReq = {
      headers: { "user-agent": isCanary ? `canary-file-touch (${clip(d.change ?? "modified", 40)})` : `decoy-${clip(d.persona ?? "service", 64)}` },
      socket: { remoteAddress: srcIp, remotePort: Number(d.sourcePort) || 0 },
      ip: srcIp,
      method: isCanary ? "FILE" : "TCP",
      path: isCanary ? clip(d.path || "", 512) : `:${Number(d.port) || 0}`,
      body: capture,
    } as unknown as Request;
    const fakeRes = {
      setHeader: () => {}, status: () => fakeRes, send: () => {}, json: () => {},
    } as unknown as Response;

    await handleTrapTriggered(fakeReq, fakeRes, hp, false /* isTest */, true /* skipResponse */);
    return true;
  } catch (err: any) {
    log.error(`recordAgentDecoyEvent error: ${err?.message ?? String(err)}`, { stack: err?.stack });
    return false;
  }
}

/**
 * testTriggerHoneypot — fires a test event without incrementing trigger count
 * or creating real alerts.
 */
export async function testTriggerHoneypot(id: string, tenantId: string): Promise<void> {
  const [hp] = await db
    .select()
    .from(honeypots)
    .where(and(eq(honeypots.id, id), eq(honeypots.tenantId, tenantId)))
    .limit(1);

  if (!hp) throw new Error("Honeypot not found");

  const fakeReq = {
    headers: { "user-agent": "ExSIEM-DeceptionTest/1.0" },
    socket: { remoteAddress: "127.0.0.1", remotePort: 0 },
    method: "GET",
    path: hp.path || "/test",
    body: "",
  } as unknown as Request;

  const fakeRes = {
    setHeader: () => {},
    status: () => fakeRes,
    send: () => {},
    json: () => {},
  } as unknown as Response;

  await handleTrapTriggered(fakeReq, fakeRes, hp, true /* isTest */);
}

// Re-export tables for use in routes
export { honeypots as honeypotsTable, deceptionEvents as deceptionEventsTable };
