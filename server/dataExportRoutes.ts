/**
 * Data Export Routes — Webhook Forwarding & Splunk HEC Output
 *
 * Provides two enterprise export channels:
 *  1. Webhooks — push SIEM events to any HTTP endpoint (JSON / CEF / LEEF)
 *  2. Splunk HEC — forward events to a Splunk HTTP Event Collector endpoint
 *
 * #StumpIndustriesLLC;)
 */

import type { Express } from "express";
import { freshSingleFlight } from "./lib/freshRefresh";
import { createHmac } from "crypto";
import { db } from "./db";
import { sql } from "drizzle-orm";
import { createChildLogger } from "./logger";
import { workerId } from "./cluster";
import { requireAdmin } from "./rbac";
import { isAllowedWebhookUrl } from "./integrationService";
import { safeFetchJson } from "./lib/ssrfGuard";
import { encryptField, decryptField, isEncrypted } from "./security";
import { DETECTION_EVENT, webhookIsWired } from "@shared/dataExportEvents";
import { setAllOtlpDestinations, markDrainKindsLoaded, isValidExportEndpoint, severityNumber, alertsToOtlpLogs, alertsToWebhookPayload, type OtlpDestination, type WebhookFormat, type ExportKind, type ExportableAlert } from "./otlpExporter";

/**
 * The webhook `secret` keys the X-ExSIEM-Signature HMAC a receiver uses to
 * decide whether a delivery is ours. Any length was accepted, so a one-character
 * secret made the signature trivially forgeable at the receiver.
 */
const EXPORT_SECRET_MIN_LENGTH = 16;
function exportSecretStrongEnough(secret: unknown): boolean {
  return typeof secret === "string" && secret.length >= EXPORT_SECRET_MIN_LENGTH;
}

// Decrypt a secret read from the DB, tolerating legacy plaintext rows written
// before at-rest encryption (mirrors LogStorageService.dec). encryptField is
// applied on every write below, so new rows are always ciphertext.
const decSecret = (v: string | null | undefined): string | null =>
  v == null ? null : (isEncrypted(v) ? decryptField(v) : v);

const log = createChildLogger("data-export");

function isAllowedExportUrl(raw: string): boolean {
  // Defer the IP-literal / private-range checks to the hardened shared guard,
  // which also blocks the decimal ("2130706433"), hex ("0x7f000001") and octal
  // ("0177.0.0.1") IPv4 notations and the IPv6 variants that this function used
  // to miss — those bypassed the old string checks and resolved to loopback /
  // private addresses (SSRF). Then layer on the DNS-name carve-outs (cloud
  // metadata host + internal TLDs) the shared guard doesn't cover.
  if (!isAllowedWebhookUrl(raw)) return false;
  let url: URL;
  try { url = new URL(raw); } catch { return false; }
  // Require TLS for export destinations by default — SIEM events, IOCs and audit
  // records forwarded over http:// are exposed on the wire and the feed can be
  // MITM-redirected. Operators with an internal plaintext collector can opt in via
  // EXSIEM_EXPORT_ALLOW_HTTP=true.
  const allowHttp = String(process.env.EXSIEM_EXPORT_ALLOW_HTTP ?? "").trim().toLowerCase() === "true";
  if (url.protocol !== "https:" && !(url.protocol === "http:" && allowHttp)) return false;
  const rawH = url.hostname.toLowerCase();
  const h = rawH.startsWith("[") ? rawH.slice(1, -1) : rawH;
  if (h.endsWith(".local") || h.endsWith(".internal")) return false;
  // Block decimal integer and hex integer IP notation (e.g. http://2130706433/ = 127.0.0.1)
  if (/^\d+$/.test(h) || /^0x[0-9a-f]+$/i.test(h)) return false;
  // IPv4 private ranges
  if (/^(10|127|169\.254|172\.(1[6-9]|2\d|3[01])|192\.168)\./.test(h)) return false;
  if (h === "169.254.169.254" || h === "metadata.google.internal") return false;
  // IPv4-mapped IPv6 (e.g. ::ffff:127.0.0.1)
  if (/^::ffff:/i.test(h)) return false;
  // Link-local IPv6 (fe80::/10)
  if (/^fe[89ab][0-9a-f]:/i.test(h)) return false;
  // Unique Local Address IPv6 (fc00::/7)
  if (/^f[cd][0-9a-f]{2}:/i.test(h)) return false;
  return true;
}

/* ─── DB bootstrap ───────────────────────────────────────────── */

async function ensureTables(): Promise<void> {
  await db.execute(sql`
    CREATE TABLE IF NOT EXISTS data_export_webhooks (
      id          UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
      tenant_id   TEXT        NOT NULL,
      name        TEXT        NOT NULL,
      url         TEXT        NOT NULL,
      secret      TEXT,
      format      TEXT        NOT NULL DEFAULT 'json'
                    CHECK (format IN ('json','cef','leef')),
      events      TEXT[]      NOT NULL DEFAULT '{}',
      enabled     BOOLEAN     NOT NULL DEFAULT TRUE,
      created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);

  await db.execute(sql`
    CREATE TABLE IF NOT EXISTS data_export_hec (
      id           UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
      tenant_id    TEXT        NOT NULL UNIQUE,
      splunk_url   TEXT        NOT NULL,
      hec_token    TEXT        NOT NULL,
      index_name   TEXT        NOT NULL DEFAULT 'main',
      source_type  TEXT        NOT NULL DEFAULT 'exsiem',
      enabled      BOOLEAN     NOT NULL DEFAULT TRUE,
      created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);

  // Per-tenant OTLP egress drains — forward detection alerts to an external
  // OpenTelemetry collector as OTLP/HTTP logs (see server/otlpExporter.ts). The
  // optional `headers` column stores an encrypted JSON object (auth tokens etc.).
  await db.execute(sql`
    CREATE TABLE IF NOT EXISTS data_export_otlp (
      id            UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
      tenant_id     TEXT        NOT NULL,
      name          TEXT        NOT NULL,
      endpoint      TEXT        NOT NULL,
      headers       TEXT,
      min_severity  TEXT        NOT NULL DEFAULT 'info'
                      CHECK (min_severity IN ('info','low','medium','high','critical')),
      enabled       BOOLEAN     NOT NULL DEFAULT TRUE,
      created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);
}

// The live detection tap publishes DETECTION_EVENT (shared/dataExportEvents.ts —
// the Data Export page reads the same module, so its picker and this tap agree).
// A webhook drain that selected ONLY other event types isn't served by this tap —
// say so out loud rather than leaving the operator to wonder why nothing arrives.
// Warn once per drain id, not on every 60s refresh.
const warnedUnwiredDrains = new Set<string>();

// Last successful read of each drain table. A transient failure reading ONE
// table must not blank that kind's drains out of the published map — pending
// retries for them would be orphan-dropped and their spooled copies deleted.
// On failure we republish the kind's last-known-good list instead.
const lastGoodDrains: Record<ExportKind, OtlpDestination[]> = { otlp: [], webhook: [], hec: [] };

/**
 * Load every enabled export drain (OTLP + webhook + Splunk HEC) into the
 * exporter. All three ride the same delivery path; only `kind` differs.
 *
 * Runs on EVERY worker (each worker's realtime pipeline fans out independently)
 * on an interval and immediately after any CRUD write.
 */
// In-flight guard: the 60s interval fire-and-forgets, and a slow DB could let an
// older tick's reads finish AFTER a newer tick (or a CRUD-triggered refresh)
// published — republishing stale lists. One refresh at a time. A request that
// arrives mid-refresh used to await the running one, which had read the tables
// before the request's write, so a new or deleted drain waited for the next
// tick; it now gets a run that starts after it (server/lib/freshRefresh.ts).
const exportDrainRefresh = freshSingleFlight<void>(() => doRefreshExportDrains());

function refreshExportDrains(): Promise<void> {
  return exportDrainRefresh.refresh();
}

async function doRefreshExportDrains(): Promise<void> {
  let anyTableRead = false;
  const loadedKinds: ExportKind[] = [];

  // ── OTLP drains ──
  try {
    const rows = await db.execute(
      sql`SELECT id, tenant_id, endpoint, headers, min_severity FROM data_export_otlp WHERE enabled = TRUE`,
    );
    anyTableRead = true;
    const list: OtlpDestination[] = [];
    const push = (d: OtlpDestination) => list.push(d);
    for (const r of rows.rows as any[]) {
      let headers: Record<string, string> = {};
      if (r.headers) {
        try { const dec = decSecret(r.headers); const parsed = dec ? JSON.parse(dec) : {}; if (parsed && typeof parsed === "object") headers = parsed; }
        catch { /* malformed headers → send with none */ }
      }
      push({
        id: String(r.id), kind: "otlp", tenantId: String(r.tenant_id), endpoint: String(r.endpoint),
        headers, timeoutMs: 5000, minSeverityNumber: severityNumber(String(r.min_severity)),
      });
    }
    lastGoodDrains.otlp = list;
    loadedKinds.push("otlp");
  } catch (err: unknown) {
    log.warn(`OTLP drain refresh failed (keeping last-known drains): ${err instanceof Error ? err.message : String(err)}`);
  }

  // ── Webhook drains ──
  try {
    const rows = await db.execute(
      sql`SELECT id, tenant_id, url, secret, format, events FROM data_export_webhooks WHERE enabled = TRUE`,
    );
    anyTableRead = true;
    const list: OtlpDestination[] = [];
    const push = (d: OtlpDestination) => list.push(d);
    const liveIds = new Set<string>();
    for (const r of rows.rows as any[]) {
      liveIds.add(String(r.id));
      const events: string[] = Array.isArray(r.events) ? r.events.map(String) : [];
      // Empty selection = "everything this tap produces". A non-empty selection
      // must include the detection event or the drain isn't for us. The REST API
      // historically accepted broader names ("all", "alert") — honor them as
      // detection-wired rather than silently dead-lettering API-created drains.
      const wired = webhookIsWired(events);
      if (!wired) {
        if (!warnedUnwiredDrains.has(String(r.id))) {
          warnedUnwiredDrains.add(String(r.id)); // once per drain, not every refresh
          log.warn(
            `data-export webhook ${r.id} subscribes only to [${events.join(", ")}], which have no live tap yet ` +
            `(only ${DETECTION_EVENT} is published) — it will receive nothing`,
          );
        }
        continue;
      }
      // Per-row secret decryption: one undecryptable row (key rotation, a corrupt
      // record) must skip THAT drain, not abort the whole kind's refresh — an
      // aborted refresh freezes lastGoodDrains, so a drain the operator later
      // deletes would keep receiving events indefinitely.
      let secret: string | undefined;
      try { secret = decSecret(r.secret) ?? undefined; }
      catch { log.warn(`data-export webhook ${r.id}: secret decryption failed — skipping this drain`); continue; }
      const fmt = String(r.format ?? "json").toLowerCase();
      push({
        id: String(r.id), kind: "webhook", tenantId: String(r.tenant_id), endpoint: String(r.url),
        headers: {},
        secret,
        webhookFormat: (fmt === "cef" || fmt === "leef" ? fmt : "json") as WebhookFormat,
        timeoutMs: 5000,
        minSeverityNumber: 0, // webhook drains filter by event type, not severity
      });
    }
    // Drop warn-marks for drains that no longer exist (or were fixed), so a
    // recreated drain with the same problem warns again.
    for (const id of [...warnedUnwiredDrains]) if (!liveIds.has(id)) warnedUnwiredDrains.delete(id);
    lastGoodDrains.webhook = list;
    loadedKinds.push("webhook");
  } catch (err: unknown) {
    log.warn(`webhook drain refresh failed (keeping last-known drains): ${err instanceof Error ? err.message : String(err)}`);
  }

  // ── Splunk HEC drains ──
  try {
    const rows = await db.execute(
      sql`SELECT id, tenant_id, splunk_url, hec_token, index_name, source_type FROM data_export_hec WHERE enabled = TRUE`,
    );
    anyTableRead = true;
    const list: OtlpDestination[] = [];
    const push = (d: OtlpDestination) => list.push(d);
    for (const r of rows.rows as any[]) {
      // Same per-row isolation as the webhook block: decryptField THROWS on a
      // GCM auth failure, and an uncaught throw here would abort the whole
      // kind's refresh on every tick.
      let token: string | null = null;
      try { token = decSecret(r.hec_token); } catch { /* fall through to the skip below */ }
      if (!token) { log.warn(`data-export HEC ${r.id} has no readable token — skipping`); continue; }
      push({
        id: String(r.id), kind: "hec", tenantId: String(r.tenant_id),
        // Store the fully-qualified collector path so the exporter just POSTs `endpoint`.
        endpoint: `${String(r.splunk_url).replace(/\/$/, "")}/services/collector/event`,
        // The HEC token rides in headers, so it reuses the exporter's existing
        // "credentials are rehydrated by id, never spooled" handling.
        headers: { Authorization: `Splunk ${token}` },
        hecIndex: String(r.index_name ?? "main"),
        hecSourceType: String(r.source_type ?? "exsiem"),
        timeoutMs: 5000, minSeverityNumber: 0,
      });
    }
    lastGoodDrains.hec = list;
    loadedKinds.push("hec");
  } catch (err: unknown) {
    log.warn(`HEC drain refresh failed (keeping last-known drains): ${err instanceof Error ? err.message : String(err)}`);
  }

  // Only publish when at least one table was actually readable. If every read
  // failed (pre-DDL boot, or the DB briefly down) publishing an empty map would
  // silently DISABLE every live drain until the next tick. Kinds whose read
  // failed THIS tick were merged from lastGoodDrains above, so a one-table blip
  // doesn't blank that kind either. markDrainKindsLoaded tells the exporter
  // which kinds are warm — until then it defers (never orphan-drops) spooled
  // retry batches for that kind.
  if (anyTableRead) {
    const byTenant = new Map<string, OtlpDestination[]>();
    for (const kind of ["otlp", "webhook", "hec"] as const) {
      for (const d of lastGoodDrains[kind]) {
        const list = byTenant.get(d.tenantId!) ?? [];
        list.push(d);
        byTenant.set(d.tenantId!, list);
      }
    }
    setAllOtlpDestinations(byTenant);
    markDrainKindsLoaded(loadedKinds);
  }
}

/* ─── Helpers ────────────────────────────────────────────────── */

function buildSignatureHeader(secret: string | null | undefined, body: string): Record<string, string> {
  if (!secret) return {};
  const hmac = createHmac("sha256", secret).update(body).digest("hex");
  return { "X-ExSIEM-Signature": `sha256=${hmac}` };
}

async function sendWebhookTest(
  url: string,
  secret: string | null | undefined,
  tenantId: string,
  format: WebhookFormat = "json",
): Promise<{ success: boolean; status: number; ms: number }> {
  // Build the test body with the SAME builders live delivery uses, in the
  // drain's configured format — a hand-rolled JSON test that a CEF/LEEF
  // endpoint happily accepts (or a JSON endpoint content-type-rejects) proves
  // nothing about whether live batches will land.
  const testAlert: ExportableAlert = {
    ruleId: "exsiem-test", ruleName: "ExSIEM webhook test", severity: "info",
    message: "ExSIEM webhook connectivity test", source: "exsiem",
    timestamp: new Date().toISOString(), tenantId,
  };
  const built = alertsToWebhookPayload([testAlert], format);
  const payload = typeof built === "string" ? built : JSON.stringify(built);
  const contentType = format === "json" ? "application/json" : "text/plain; charset=utf-8";

  const start = Date.now();
  try {
    // safeFetchJson PINS the socket to the guard-resolved IP (guardedLookup),
    // guards literal private/metadata hosts, and refuses 3xx — closing the
    // TOCTOU DNS-rebind that a bare fetch() + one-shot pre-flight DNS check left
    // open (a 0-TTL name public at check time, 169.254.169.254 at connect time).
    const res = await safeFetchJson(url, {
      method: "POST",
      headers: {
        "Content-Type": contentType,
        ...buildSignatureHeader(secret, payload),
      },
      body: payload,
      timeoutMs: 5_000,
    });
    return { success: res.ok, status: res.status, ms: Date.now() - start };
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    log.warn(`Webhook test failed for ${url}: ${message}`);
    return { success: false, status: 0, ms: Date.now() - start };
  }
}

async function sendHecTest(
  splunkUrl: string,
  hecToken: string,
  indexName: string,
  sourceType: string,
): Promise<{ success: boolean; status: number; ms: number }> {
  const payload = JSON.stringify({
    time: Math.floor(Date.now() / 1000),
    host: "exsiem",
    sourcetype: sourceType,
    index: indexName,
    event: { test: true },
  });

  const endpoint = `${splunkUrl.replace(/\/$/, "")}/services/collector/event`;
  const start = Date.now();
  try {
    // See sendWebhookTest: safeFetchJson pins the resolved IP and refuses
    // redirects, closing the DNS-rebind TOCTOU a bare fetch() left open.
    const res = await safeFetchJson(endpoint, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Splunk ${hecToken}`,
      },
      body: payload,
      timeoutMs: 5_000,
    });
    return { success: res.ok, status: res.status, ms: Date.now() - start };
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    log.warn(`HEC test failed for ${endpoint}: ${message}`);
    return { success: false, status: 0, ms: Date.now() - start };
  }
}

/* ─── Route registration ─────────────────────────────────────── */

export function registerDataExportRoutes(
  app: Express,
  isAuthenticated: (...a: any[]) => any,
  enforceTenantIsolation: (...a: any[]) => any,
  apiLimiter: (...a: any[]) => any,
): void {
  // Data-export endpoints configure outbound channels (Splunk HEC tokens,
  // arbitrary webhook URLs) that carry the tenant's SIEM events. Every
  // endpoint here is admin-only — a viewer who could read the HEC config
  // would see the Splunk auth token, and a viewer who could POST a webhook
  // would have an exfil channel they own.
  const mw = [apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation];

  // Ensure tables exist at startup (non-blocking — only runs on worker 1 to avoid DDL races)
  if (workerId() <= 1) {
    ensureTables().catch((err: unknown) => {
      const message = err instanceof Error ? err.message : String(err);
      log.warn(`data_export table init skipped: ${message}`);
    });
  }

  // Load per-tenant OTLP drains into the exporter's in-process cache on EVERY
  // worker, then refresh on an interval (the table-missing race is tolerated).
  // A short initial delay lets worker 1's ensureTables win first.
  const initialRefresh = setTimeout(() => { void refreshExportDrains(); }, 2_000);
  (initialRefresh as any).unref?.();
  setInterval(() => { void refreshExportDrains(); }, 60_000).unref?.();

  /* ── Webhooks ── */

  // GET /api/data-export/webhooks
  app.get("/api/data-export/webhooks", ...mw, async (req: any, res: any) => {
    try {
      const tenantId: string = (req as any).tenantId;
      // Explicit column list — never return the HMAC signing `secret` (a holder
      // could forge valid X-ExSIEM-Signature headers for the export feed).
      const rows = await db.execute(
        sql`SELECT id, tenant_id, name, url, format, events, enabled, created_at
            FROM data_export_webhooks WHERE tenant_id = ${tenantId} ORDER BY created_at DESC`,
      );
      res.json({ webhooks: rows.rows });
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : String(err);
      log.error(`GET /api/data-export/webhooks failed: ${message}`);
      res.status(500).json({ error: "Failed to fetch webhooks" });
    }
  });

  // POST /api/data-export/webhooks
  app.post("/api/data-export/webhooks", ...mw, async (req: any, res: any) => {
    try {
      const tenantId: string = (req as any).tenantId;
      const { name, url, secret, format = "json", events = [] } = req.body as {
        name?: string;
        url?: string;
        secret?: string;
        format?: string;
        events?: string[];
      };

      if (!name || !url) {
        return res.status(400).json({ error: "name and url are required" });
      }
      if (!isAllowedExportUrl(url)) {
        return res.status(400).json({ error: "url must be a public HTTPS endpoint (set EXSIEM_EXPORT_ALLOW_HTTP=true to permit http)" });
      }
      if (secret !== undefined && secret !== null && secret !== "" && !exportSecretStrongEnough(secret)) {
        return res.status(400).json({ error: `secret must be at least ${EXPORT_SECRET_MIN_LENGTH} characters — it keys the X-ExSIEM-Signature HMAC the receiver trusts` });
      }
      if (!["json", "cef", "leef"].includes(format)) {
        return res.status(400).json({ error: "format must be json, cef, or leef" });
      }
      // Per-tenant cap: an export destination is an outbound event-forwarding
      // channel, so bound how many a tenant can register (storage + fan-out guard).
      const MAX_WEBHOOKS_PER_TENANT = 50;
      const countRes = await db.execute(sql`SELECT COUNT(*)::int AS n FROM data_export_webhooks WHERE tenant_id = ${tenantId}`);
      if (Number((countRes.rows?.[0] as any)?.n ?? 0) >= MAX_WEBHOOKS_PER_TENANT) {
        return res.status(409).json({ error: `Webhook limit reached (${MAX_WEBHOOKS_PER_TENANT} per tenant); delete an existing one first` });
      }

      // Whitelist-validate event types before building postgres array literal.
      // Includes the granular ids the UI actually emits (alert.created, log.critical,
      // …) — without them every client selection was filtered out to [] and the
      // webhook saved with no events, silently discarding the user's choice.
      const VALID_EVENTS = new Set(["alert", "offense", "log", "threat", "ioc", "compliance", "audit", "all",
        "alert.created", "offense.created", "log.critical", "log.warning"]);
      const safeEvents = (Array.isArray(events) ? events : []).filter(e => typeof e === "string" && VALID_EVENTS.has(e));
      const result = await db.execute(sql`
        INSERT INTO data_export_webhooks (tenant_id, name, url, secret, format, events)
        VALUES (${tenantId}, ${name}, ${url}, ${secret ? encryptField(secret) : null}, ${format}, ${sql`ARRAY[${sql.join(safeEvents.map(e => sql`${e}`), sql`, `)}]::text[]`})
        RETURNING id, tenant_id, name, url, format, events, enabled, created_at
      `);
      await refreshExportDrains(); // live delivery starts now, not at the next 60s tick
      res.status(201).json({ webhook: result.rows[0] });
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : String(err);
      log.error(`POST /api/data-export/webhooks failed: ${message}`);
      res.status(500).json({ error: "Failed to create webhook" });
    }
  });

  // PUT /api/data-export/webhooks/:id
  // Single-item GET (API_GAPS backlog closure). Uses the SAME explicit column
  // list as the list route — the HMAC signing `secret` is never returned (a
  // holder could forge valid X-ExSIEM-Signature headers for the export feed).
  app.get("/api/data-export/webhooks/:id", ...mw, async (req: any, res: any) => {
    try {
      const tenantId: string = (req as any).tenantId;
      const { id } = req.params as { id: string };
      const rows = await db.execute(
        sql`SELECT id, tenant_id, name, url, format, events, enabled, created_at
            FROM data_export_webhooks WHERE id = ${id} AND tenant_id = ${tenantId} LIMIT 1`,
      );
      if (rows.rows.length === 0) return res.status(404).json({ error: "Webhook not found" });
      res.json(rows.rows[0]);
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : String(err);
      log.error(`GET /api/data-export/webhooks/:id failed: ${message}`);
      res.status(500).json({ error: "Failed to fetch webhook" });
    }
  });

  app.put("/api/data-export/webhooks/:id", ...mw, async (req: any, res: any) => {
    try {
      const tenantId: string = (req as any).tenantId;
      const { id } = req.params as { id: string };
      const { name, url, secret, format, events, enabled } = req.body as {
        name?: string;
        url?: string;
        secret?: string;
        format?: string;
        events?: string[];
        enabled?: boolean;
      };

      if (url !== undefined && !isAllowedExportUrl(url)) {
        return res.status(400).json({ error: "url must be a public HTTPS/HTTP endpoint" });
      }
      // The same floor the create route applies: a one-character HMAC key
      // could still be set by editing a drain.
      if (typeof secret === "string" && secret !== "" && !exportSecretStrongEnough(secret)) {
        return res.status(400).json({ error: `secret must be at least ${EXPORT_SECRET_MIN_LENGTH} characters — it keys the X-ExSIEM-Signature HMAC the receiver trusts` });
      }
      // Validate format on update like POST does — otherwise a bad value reaches the
      // DDL CHECK constraint and surfaces as a 500 instead of a clean 400.
      if (format !== undefined && !["json", "cef", "leef"].includes(format)) {
        return res.status(400).json({ error: "format must be json, cef, or leef" });
      }

      // Verify ownership
      const existing = await db.execute(
        sql`SELECT id FROM data_export_webhooks WHERE id = ${id} AND tenant_id = ${tenantId}`,
      );
      if (existing.rows.length === 0) {
        return res.status(404).json({ error: "Webhook not found" });
      }

      const VALID_EVENTS_PUT = new Set(["alert", "offense", "log", "threat", "ioc", "compliance", "audit", "all",
        "alert.created", "offense.created", "log.critical", "log.warning"]);
      const safeEventsPut = events != null ? (Array.isArray(events) ? events : []).filter(e => typeof e === "string" && VALID_EVENTS_PUT.has(e)) : null;

      const result = await db.execute(sql`
        UPDATE data_export_webhooks SET
          name      = COALESCE(${name ?? null},    name),
          url       = COALESCE(${url ?? null},     url),
          secret    = CASE WHEN ${secret !== undefined ? "true" : "false"}::boolean THEN ${secret ? encryptField(secret) : null} ELSE secret END,
          format    = COALESCE(${format ?? null},  format),
          events    = COALESCE(${safeEventsPut != null ? sql`ARRAY[${sql.join(safeEventsPut.map(e => sql`${e}`), sql`, `)}]::text[]` : sql`NULL`}, events),
          enabled   = COALESCE(${enabled ?? null}, enabled)
        WHERE id = ${id} AND tenant_id = ${tenantId}
        RETURNING id, tenant_id, name, url, format, events, enabled, created_at
      `);
      await refreshExportDrains(); // a disabled/edited drain must stop/change delivery immediately
      res.json({ webhook: result.rows[0] });
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : String(err);
      log.error(`PUT /api/data-export/webhooks/:id failed: ${message}`);
      res.status(500).json({ error: "Failed to update webhook" });
    }
  });

  // DELETE /api/data-export/webhooks/:id
  app.delete("/api/data-export/webhooks/:id", ...mw, async (req: any, res: any) => {
    try {
      const tenantId: string = (req as any).tenantId;
      const { id } = req.params as { id: string };

      await db.execute(
        sql`DELETE FROM data_export_webhooks WHERE id = ${id} AND tenant_id = ${tenantId}`,
      );
      await refreshExportDrains(); // a deleted drain must stop receiving events immediately
      res.status(204).send();
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : String(err);
      log.error(`DELETE /api/data-export/webhooks/:id failed: ${message}`);
      res.status(500).json({ error: "Failed to delete webhook" });
    }
  });

  // POST /api/data-export/webhooks/:id/test
  app.post("/api/data-export/webhooks/:id/test", ...mw, async (req: any, res: any) => {
    try {
      const tenantId: string = (req as any).tenantId;
      const { id } = req.params as { id: string };

      const existing = await db.execute(
        sql`SELECT url, secret, format FROM data_export_webhooks WHERE id = ${id} AND tenant_id = ${tenantId}`,
      );
      if (existing.rows.length === 0) {
        return res.status(404).json({ error: "Webhook not found" });
      }

      const row = existing.rows[0] as { url: string; secret: string | null; format: string | null };
      const fmt = String(row.format ?? "json").toLowerCase();
      const result = await sendWebhookTest(row.url, decSecret(row.secret), tenantId,
        (fmt === "cef" || fmt === "leef" ? fmt : "json") as WebhookFormat);
      res.json(result);
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : String(err);
      log.error(`POST /api/data-export/webhooks/:id/test failed: ${message}`);
      res.status(500).json({ error: "Test request failed" });
    }
  });

  /* ── Splunk HEC ── */

  // GET /api/data-export/hec/config
  app.get("/api/data-export/hec/config", ...mw, async (req: any, res: any) => {
    try {
      const tenantId: string = (req as any).tenantId;
      const rows = await db.execute(
        sql`SELECT id, tenant_id, splunk_url, index_name, source_type, enabled, created_at
            FROM data_export_hec WHERE tenant_id = ${tenantId}`,
      );
      // Omit the HEC token from the response for security
      res.json({ config: rows.rows[0] ?? null });
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : String(err);
      log.error(`GET /api/data-export/hec/config failed: ${message}`);
      res.status(500).json({ error: "Failed to fetch HEC config" });
    }
  });

  // POST /api/data-export/hec/config
  app.post("/api/data-export/hec/config", ...mw, async (req: any, res: any) => {
    try {
      const tenantId: string = (req as any).tenantId;
      const { splunkUrl, token, index = "main", source = "exsiem" } = req.body as {
        splunkUrl?: string;
        token?: string;
        index?: string;
        source?: string;
      };

      if (!splunkUrl || !token) {
        return res.status(400).json({ error: "splunkUrl and token are required" });
      }
      if (!isAllowedExportUrl(splunkUrl)) {
        return res.status(400).json({ error: "splunkUrl must be a public HTTPS/HTTP endpoint" });
      }

      const result = await db.execute(sql`
        INSERT INTO data_export_hec (tenant_id, splunk_url, hec_token, index_name, source_type)
        VALUES (${tenantId}, ${splunkUrl}, ${encryptField(token)}, ${index}, ${source})
        ON CONFLICT (tenant_id) DO UPDATE SET
          splunk_url  = EXCLUDED.splunk_url,
          hec_token   = EXCLUDED.hec_token,
          index_name  = EXCLUDED.index_name,
          source_type = EXCLUDED.source_type,
          enabled     = TRUE
        RETURNING id, tenant_id, splunk_url, index_name, source_type, enabled, created_at
      `);
      await refreshExportDrains(); // live delivery starts now, not at the next 60s tick
      res.json({ config: result.rows[0] });
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : String(err);
      log.error(`POST /api/data-export/hec/config failed: ${message}`);
      res.status(500).json({ error: "Failed to save HEC config" });
    }
  });

  // DELETE /api/data-export/hec/config — without this, a tenant that configured
  // HEC forwarding had NO way to stop it through the product (the upsert forces
  // enabled=TRUE and no delete/toggle route existed): the full alert stream kept
  // flowing to Splunk until someone overwrote the URL with a dead endpoint.
  app.delete("/api/data-export/hec/config", ...mw, async (req: any, res: any) => {
    try {
      const tenantId: string = (req as any).tenantId;
      await db.execute(sql`DELETE FROM data_export_hec WHERE tenant_id = ${tenantId}`);
      await refreshExportDrains(); // forwarding stops immediately
      res.status(204).send();
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : String(err);
      log.error(`DELETE /api/data-export/hec/config failed: ${message}`);
      res.status(500).json({ error: "Failed to delete HEC config" });
    }
  });

  // POST /api/data-export/hec/test
  app.post("/api/data-export/hec/test", ...mw, async (req: any, res: any) => {
    try {
      const tenantId: string = (req as any).tenantId;
      const rows = await db.execute(
        sql`SELECT splunk_url, hec_token, index_name, source_type
            FROM data_export_hec WHERE tenant_id = ${tenantId}`,
      );

      if (rows.rows.length === 0) {
        return res.status(404).json({ error: "No HEC config found. Save a config first." });
      }

      const row = rows.rows[0] as {
        splunk_url: string;
        hec_token: string;
        index_name: string;
        source_type: string;
      };

      const result = await sendHecTest(row.splunk_url, decSecret(row.hec_token) ?? "", row.index_name, row.source_type);
      res.json(result);
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : String(err);
      log.error(`POST /api/data-export/hec/test failed: ${message}`);
      res.status(500).json({ error: "HEC test failed" });
    }
  });

  /* ── OTLP drains (egress to an OpenTelemetry collector) ── */

  const OTLP_SEVERITIES = ["info", "low", "medium", "high", "critical"];
  const MAX_OTLP_PER_TENANT = 20;

  // List — never returns the (encrypted) headers value; exposes only whether
  // custom headers are set, so a stored auth token can't be read back.
  app.get("/api/data-export/otlp", ...mw, async (req: any, res: any) => {
    try {
      const tenantId: string = (req as any).tenantId;
      const rows = await db.execute(
        sql`SELECT id, tenant_id, name, endpoint, (headers IS NOT NULL) AS has_headers, min_severity, enabled, created_at
            FROM data_export_otlp WHERE tenant_id = ${tenantId} ORDER BY created_at DESC`,
      );
      res.json({ otlp: rows.rows });
    } catch (err: unknown) {
      log.error(`GET /api/data-export/otlp failed: ${err instanceof Error ? err.message : String(err)}`);
      res.status(500).json({ error: "Failed to fetch OTLP drains" });
    }
  });

  // Create
  app.post("/api/data-export/otlp", ...mw, async (req: any, res: any) => {
    try {
      const tenantId: string = (req as any).tenantId;
      const { name, endpoint, headers, minSeverity = "info", enabled = true } = req.body as {
        name?: string; endpoint?: string; headers?: Record<string, string>; minSeverity?: string; enabled?: boolean;
      };
      if (!name || !endpoint) return res.status(400).json({ error: "name and endpoint are required" });
      if (!isValidExportEndpoint(endpoint) || !isAllowedExportUrl(endpoint)) {
        return res.status(400).json({ error: "endpoint must be a public http(s) OTLP logs URL (e.g. https://collector/v1/logs)" });
      }
      if (!OTLP_SEVERITIES.includes(minSeverity)) return res.status(400).json({ error: `minSeverity must be one of ${OTLP_SEVERITIES.join(", ")}` });
      if (headers != null && (typeof headers !== "object" || Array.isArray(headers))) return res.status(400).json({ error: "headers must be a JSON object" });
      const countRes = await db.execute(sql`SELECT COUNT(*)::int AS n FROM data_export_otlp WHERE tenant_id = ${tenantId}`);
      if (Number((countRes.rows?.[0] as any)?.n ?? 0) >= MAX_OTLP_PER_TENANT) {
        return res.status(409).json({ error: `OTLP drain limit reached (${MAX_OTLP_PER_TENANT} per tenant); delete an existing one first` });
      }
      const headersEnc = headers && Object.keys(headers).length ? encryptField(JSON.stringify(headers)) : null;
      const result = await db.execute(sql`
        INSERT INTO data_export_otlp (tenant_id, name, endpoint, headers, min_severity, enabled)
        VALUES (${tenantId}, ${name}, ${endpoint}, ${headersEnc}, ${minSeverity}, ${!!enabled})
        RETURNING id, tenant_id, name, endpoint, (headers IS NOT NULL) AS has_headers, min_severity, enabled, created_at
      `);
      await refreshExportDrains();
      res.status(201).json({ otlp: result.rows[0] });
    } catch (err: unknown) {
      log.error(`POST /api/data-export/otlp failed: ${err instanceof Error ? err.message : String(err)}`);
      res.status(500).json({ error: "Failed to create OTLP drain" });
    }
  });

  // Update (partial). Headers only change when the key is present in the body.
  app.put("/api/data-export/otlp/:id", ...mw, async (req: any, res: any) => {
    try {
      const tenantId: string = (req as any).tenantId;
      const { id } = req.params as { id: string };
      const { name, endpoint, headers, minSeverity, enabled } = req.body as {
        name?: string; endpoint?: string; headers?: Record<string, string> | null; minSeverity?: string; enabled?: boolean;
      };
      if (endpoint !== undefined && (!isValidExportEndpoint(endpoint) || !isAllowedExportUrl(endpoint))) {
        return res.status(400).json({ error: "endpoint must be a public http(s) OTLP logs URL" });
      }
      if (minSeverity !== undefined && !OTLP_SEVERITIES.includes(minSeverity)) {
        return res.status(400).json({ error: `minSeverity must be one of ${OTLP_SEVERITIES.join(", ")}` });
      }
      if (headers !== undefined && headers !== null && (typeof headers !== "object" || Array.isArray(headers))) {
        return res.status(400).json({ error: "headers must be a JSON object or null" });
      }
      const headersProvided = headers !== undefined;
      // The stored headers are write-only (GET says only has_headers), so they
      // usually carry the collector's auth token. They go only to the endpoint
      // they were entered for: a request that moves the endpoint must send the
      // headers again (or null to drop them) — see lib/credentialDestination.ts.
      if (endpoint !== undefined && !headersProvided) {
        const cur = await db.execute(sql`SELECT endpoint, (headers IS NOT NULL) AS has_headers FROM data_export_otlp WHERE id = ${id} AND tenant_id = ${tenantId}`);
        const row = cur.rows[0] as { endpoint: string; has_headers: boolean } | undefined;
        if (row && row.has_headers && String(row.endpoint) !== endpoint) {
          return res.status(400).json({ error: "headers must be entered again: this change moves endpoint, and the stored headers are only sent to the endpoint they were entered for (send headers, or null to drop them)" });
        }
      }
      const headersEnc = headers && Object.keys(headers).length ? encryptField(JSON.stringify(headers)) : null;
      const result = await db.execute(sql`
        UPDATE data_export_otlp SET
          name         = COALESCE(${name ?? null}, name),
          endpoint     = COALESCE(${endpoint ?? null}, endpoint),
          headers      = CASE WHEN ${headersProvided}::boolean THEN ${headersEnc} ELSE headers END,
          min_severity = COALESCE(${minSeverity ?? null}, min_severity),
          enabled      = COALESCE(${enabled ?? null}, enabled)
        WHERE id = ${id} AND tenant_id = ${tenantId}
        RETURNING id, tenant_id, name, endpoint, (headers IS NOT NULL) AS has_headers, min_severity, enabled, created_at
      `);
      if (result.rows.length === 0) return res.status(404).json({ error: "OTLP drain not found" });
      await refreshExportDrains();
      res.json({ otlp: result.rows[0] });
    } catch (err: unknown) {
      log.error(`PUT /api/data-export/otlp/:id failed: ${err instanceof Error ? err.message : String(err)}`);
      res.status(500).json({ error: "Failed to update OTLP drain" });
    }
  });

  // Delete
  app.delete("/api/data-export/otlp/:id", ...mw, async (req: any, res: any) => {
    try {
      const tenantId: string = (req as any).tenantId;
      const { id } = req.params as { id: string };
      const result = await db.execute(sql`DELETE FROM data_export_otlp WHERE id = ${id} AND tenant_id = ${tenantId} RETURNING id`);
      if (result.rows.length === 0) return res.status(404).json({ error: "OTLP drain not found" });
      await refreshExportDrains();
      res.json({ deleted: true });
    } catch (err: unknown) {
      log.error(`DELETE /api/data-export/otlp/:id failed: ${err instanceof Error ? err.message : String(err)}`);
      res.status(500).json({ error: "Failed to delete OTLP drain" });
    }
  });

  // Test — send one sample OTLP log to the configured endpoint (uses the stored,
  // decrypted headers) via the SSRF-guarded fetch and reports the result.
  app.post("/api/data-export/otlp/:id/test", ...mw, async (req: any, res: any) => {
    const start = Date.now();
    try {
      const tenantId: string = (req as any).tenantId;
      const { id } = req.params as { id: string };
      const rows = await db.execute(
        sql`SELECT endpoint, headers FROM data_export_otlp WHERE id = ${id} AND tenant_id = ${tenantId} LIMIT 1`,
      );
      if (rows.rows.length === 0) return res.status(404).json({ error: "OTLP drain not found" });
      const row = rows.rows[0] as { endpoint: string; headers: string | null };
      let headers: Record<string, string> = {};
      if (row.headers) { try { const dec = decSecret(row.headers); const parsed = dec ? JSON.parse(dec) : {}; if (parsed && typeof parsed === "object") headers = parsed; } catch { /* ignore */ } }
      const payload = alertsToOtlpLogs([{
        ruleName: "ExSIEM OTLP drain test", severity: "info", source: "data-export",
        message: "Test event from ExSIEM OTLP drain", timestamp: new Date().toISOString(), tenantId,
      }]);
      const result = await safeFetchJson(row.endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json", ...headers },
        body: JSON.stringify(payload),
        timeoutMs: 5_000,
      });
      res.json({ success: result.ok, status: result.status, ms: Date.now() - start });
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : String(err);
      log.warn(`OTLP drain test failed: ${message}`);
      res.status(200).json({ success: false, status: 0, ms: Date.now() - start });
    }
  });
}
