/**
 * Splunk HEC-compatible receiver.
 *
 * Lets any tool that already speaks Splunk's HTTP Event Collector (the Splunk
 * logging drivers, Fluentd/Fluent Bit `splunk_hec` outputs, Vector's
 * `splunk_hec_logs` sink, OTel's Splunk HEC exporter, countless app SDKs) ship
 * to ExSIEM by changing only the URL — no reformatting. This was the one
 * table-stakes ingest path the platform advertised (the API-key service reserves
 * the `hec`/`collector` scopes) but never actually served.
 *
 * Endpoints (Splunk-compatible):
 *   POST /services/collector/event   — JSON HEC events ({event, time, host, ...})
 *   POST /services/collector         — alias of /event
 *   POST /services/collector/raw     — raw body; each line is one event
 *   GET|POST /services/collector/health[/1.0] — health probe
 *   (also mounted under /api/hec/* so it works behind a prefix-stripping proxy)
 *
 * Auth: `Authorization: Splunk <token>` (also accepts `Bearer <token>`), where
 * <token> is an ExSIEM API key or agent token — the same credential /api/logs/
 * ingest resolves. Response envelope matches Splunk: {text, code}.
 *
 * #StumpIndustriesLLC;)
 */

import type { Express, Request, Response } from "express";
import express from "express";
import { createHash, randomUUID } from "crypto";
import { storage } from "./storage";
import { createChildLogger } from "./logger";
import { processIngestedLogs, authorizeIngestApiKey, type IngestableLog } from "./routes";

const log = createChildLogger("hec");

/**
 * Path prefixes the HEC receiver serves. Exported so server/index.ts can mount
 * the raw-body capture on exactly these paths and nothing else.
 */
export const HEC_PATH_PREFIXES = ["/services/collector", "/api/hec"];

/**
 * Raw-body capture for HEC paths — MUST be mounted BEFORE the global
 * express.json()/express.urlencoded() parsers in server/index.ts.
 *
 * Why this exists (found by an end-to-end curl, not by unit tests): the global
 * parsers run at index.ts:388-389, long before registerRoutes() mounts these
 * routes, and a body stream can only be consumed ONCE. So a Splunk client
 * POSTing `application/json` had its body eaten by express.json and arrived here
 * as a parsed OBJECT — `String(obj)` is "[object Object]", which parses to
 * nothing and returned {"text":"No data"} for a perfectly valid event. Worse,
 * HEC's real-world /event body is often SEVERAL concatenated JSON objects, which
 * is not valid JSON at all: express.json rejects it outright, and /raw bodies
 * (arbitrary bytes, frequently sent as x-www-form-urlencoded by shippers and
 * curl alike) were mangled into form KEYS by express.urlencoded.
 *
 * Capturing raw bytes first fixes all three. body-parser sets `req._body = true`,
 * so the later global parsers see the body as already handled and skip it —
 * nothing else in the app changes.
 */
export const hecRawBody = express.raw({ type: () => true, limit: "20mb" });

/**
 * Normalize whatever survived the middleware chain into the raw request text.
 * Buffer (correctly captured) → string. Already-a-string → itself. A parsed
 * object means the early capture was NOT mounted; re-serializing recovers the
 * single-well-formed-event case rather than failing outright, though the
 * concatenated multi-object form is unrecoverable by then — which is precisely
 * why the early capture is not optional in production.
 */
function rawBodyText(req: Request): string {
  const b: any = (req as any).body;
  if (Buffer.isBuffer(b)) return b.toString("utf8");
  if (typeof b === "string") return b;
  if (b && typeof b === "object") {
    const keys = Object.keys(b);
    if (keys.length === 0) return "";
    // express.urlencoded turns a raw text body into a single KEY with an empty
    // value — recover that text rather than JSON-stringifying a bogus wrapper.
    if (keys.length === 1 && b[keys[0]] === "") return keys[0];
    try { return JSON.stringify(b); } catch { return ""; }
  }
  return "";
}

// Splunk HEC response codes we emit (subset of the documented set).
const HEC = {
  success: { text: "Success", code: 0 },
  noData: { text: "No data", code: 5 },
  invalidToken: { text: "Invalid token", code: 4 },
  tokenRequired: { text: "Token is required", code: 2 },
  invalidData: { text: "Invalid data format", code: 6 },
};

/** Resolve the HEC token (Splunk/Bearer) to a tenant, mirroring /api/logs/ingest. */
async function resolveHecTenant(req: Request): Promise<{ tenantId: string } | { status: number; body: any }> {
  const auth = (req.headers.authorization as string | undefined) ?? "";
  // Splunk sends "Authorization: Splunk <token>"; accept Bearer too.
  const m = /^(?:Splunk|Bearer)\s+(.+)$/i.exec(auth.trim());
  const token = m?.[1]?.trim();
  if (!token) return { status: 401, body: HEC.tokenRequired };

  const hash = createHash("sha256").update(token).digest("hex");

  // Try an ExSIEM API key first (the recommended HEC token), then an agent token.
  try {
    const key = await (storage as any).getApiKeyByHash?.(hash);
    if (key) {
      const verdict = authorizeIngestApiKey(key, req);
      if ("status" in verdict) return { status: verdict.status, body: { text: verdict.message, code: 4 } };
      return { tenantId: verdict.tenantId };
    }
  } catch { /* fall through */ }

  try {
    const agentCfg = await storage.getAgentByTokenHash?.(hash);
    if (agentCfg?.tenantId) return { tenantId: agentCfg.tenantId };
  } catch { /* fall through */ }

  return { status: 401, body: HEC.invalidToken };
}

/** HEC `time` is epoch seconds (may be fractional / ms). Normalize to a Date. */
function hecTime(v: any): Date {
  if (v == null || v === "") return new Date();
  const n = typeof v === "number" ? v : parseFloat(String(v));
  if (!isFinite(n)) { const d = new Date(v); return isNaN(d.getTime()) ? new Date() : d; }
  // Heuristic: >1e12 is already ms, otherwise seconds. Splunk documents seconds.
  const ms = n > 1e12 ? n : n * 1000;
  const d = new Date(ms);
  return isNaN(d.getTime()) ? new Date() : d;
}

function levelFrom(v: any): "error" | "warn" | "info" | "debug" {
  const s = String(v ?? "").toLowerCase();
  if (["emergency", "alert", "critical", "error", "fatal", "severe", "err"].includes(s)) return "error";
  if (["warn", "warning", "notice"].includes(s)) return "warn";
  if (["debug", "trace", "verbose"].includes(s)) return "debug";
  return "info";
}

/**
 * Parse a HEC /event body into an array of raw event objects.
 *
 * Splunk accepts MULTIPLE JSON objects concatenated (whitespace/newline
 * separated) in one request — NOT a JSON array — so JSON.parse on the whole
 * body fails for the common multi-event case. Scan for top-level JSON values.
 */
function parseHecEventBody(raw: string): any[] {
  const s = raw.trim();
  if (!s) return [];
  // Fast path: a single value or a JSON array.
  try {
    const one = JSON.parse(s);
    return Array.isArray(one) ? one : [one];
  } catch { /* multi-object stream — scan below */ }

  const out: any[] = [];
  let depth = 0, start = -1, inStr = false, esc = false;
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (inStr) {
      if (esc) esc = false;
      else if (ch === "\\") esc = true;
      else if (ch === '"') inStr = false;
      continue;
    }
    if (ch === '"') { inStr = true; continue; }
    if (ch === "{") { if (depth === 0) start = i; depth++; }
    else if (ch === "}") {
      depth--;
      if (depth === 0 && start >= 0) {
        try { out.push(JSON.parse(s.slice(start, i + 1))); } catch { /* skip malformed object */ }
        start = -1;
      }
    }
  }
  return out;
}

const MAX_EVENTS_PER_REQUEST = 10_000;

/** Turn a HEC event object into an IngestableLog. */
function eventToLog(ev: any, reqIp: string | undefined): IngestableLog | null {
  // `event` is required by HEC/event; may be a string or an object.
  const e = ev?.event;
  let message: string;
  if (typeof e === "string") message = e;
  else if (e != null) { try { message = JSON.stringify(e); } catch { message = String(e); } }
  else return null; // no `event` field → not a valid HEC event object

  const fields = (ev?.fields && typeof ev.fields === "object") ? ev.fields : {};
  const eObj = (e && typeof e === "object") ? e : {};
  return {
    timestamp: hecTime(ev?.time),
    source: String(ev?.sourcetype ?? ev?.source ?? ev?.host ?? "splunk-hec"),
    level: levelFrom(eObj.level ?? eObj.severity ?? fields.level ?? ev?.level),
    category: String(ev?.sourcetype ?? "hec"),
    message,
    rawPayload: ev,
    sourceIp: (typeof eObj.src_ip === "string" ? eObj.src_ip : undefined)
      ?? (typeof fields.src_ip === "string" ? fields.src_ip : undefined)
      ?? (typeof ev?.host === "string" && /^\d+\.\d+\.\d+\.\d+$/.test(ev.host) ? ev.host : undefined)
      ?? reqIp,
  } as IngestableLog;
}

export function registerHecRoutes(app: Express): void {
  // Defense in depth: also attach the raw capture at the route level. In
  // production index.ts mounts `hecRawBody` on HEC_PATH_PREFIXES ahead of the
  // global parsers (the only placement that actually works — see hecRawBody);
  // this second mount is a no-op there (body-parser skips an already-parsed
  // body) but keeps the router self-contained if it is ever mounted standalone.
  const rawBody = hecRawBody;

  const eventHandler = async (req: Request, res: Response) => {
    try {
      const auth = await resolveHecTenant(req);
      if ("status" in auth) return res.status(auth.status).json(auth.body);
      const tenantId = auth.tenantId;

      const raw = rawBodyText(req);
      const events = parseHecEventBody(raw);
      if (events.length === 0) return res.status(400).json(HEC.noData);
      if (events.length > MAX_EVENTS_PER_REQUEST) {
        return res.status(413).json({ text: `Too many events (${events.length}); cap is ${MAX_EVENTS_PER_REQUEST}`, code: 6 });
      }

      const logs: IngestableLog[] = [];
      for (const ev of events) {
        const l = eventToLog(ev, req.ip);
        if (l) logs.push(l);
      }
      if (logs.length === 0) return res.status(400).json(HEC.invalidData);

      const result = await processIngestedLogs(logs, tenantId, randomUUID(), "splunk_hec");
      // HEC's envelope has no per-event accounting; return Splunk's success shape
      // plus ExSIEM's accepted/dropped counts as an extension.
      return res.json({ ...HEC.success, accepted: result.accepted, dropped: result.dropped });
    } catch (err: any) {
      log.error(`HEC /event error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      return res.status(500).json({ text: "Internal error", code: 8 });
    }
  };

  const rawHandler = async (req: Request, res: Response) => {
    try {
      const auth = await resolveHecTenant(req);
      if ("status" in auth) return res.status(auth.status).json(auth.body);
      const tenantId = auth.tenantId;

      const body = rawBodyText(req);
      const lines = body.split(/\r?\n/).filter((l: string) => l.trim());
      if (lines.length === 0) return res.status(400).json(HEC.noData);
      if (lines.length > MAX_EVENTS_PER_REQUEST) {
        return res.status(413).json({ text: `Too many events (${lines.length}); cap is ${MAX_EVENTS_PER_REQUEST}`, code: 6 });
      }
      // /raw metadata comes from query params (Splunk convention).
      const q = req.query as Record<string, string>;
      const source = String(q.sourcetype ?? q.source ?? "splunk-hec-raw");
      const ts = q.time ? hecTime(q.time) : undefined;
      const logs: IngestableLog[] = lines.map((line: string) => ({
        timestamp: ts ?? new Date(),
        source,
        level: "info",
        category: q.sourcetype ? String(q.sourcetype) : "hec-raw",
        message: line,
        rawPayload: { raw: line, ...(q.host ? { host: q.host } : {}) },
        sourceIp: req.ip,
      } as IngestableLog));

      const result = await processIngestedLogs(logs, tenantId, randomUUID(), "splunk_hec");
      return res.json({ ...HEC.success, accepted: result.accepted, dropped: result.dropped });
    } catch (err: any) {
      log.error(`HEC /raw error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      return res.status(500).json({ text: "Internal error", code: 8 });
    }
  };

  const health = (_req: Request, res: Response) => res.json({ text: "HEC is available and accepting input", code: 17 });

  // Mount at Splunk's canonical paths and under /api/hec (reserved scope prefix)
  // so it also works behind a proxy that strips /api.
  for (const base of ["/services/collector", "/api/hec/services/collector"]) {
    app.get(`${base}/health`, health);
    app.get(`${base}/health/1.0`, health);
    app.post(`${base}/health`, health);
    app.post(`${base}/event`, rawBody, eventHandler);
    app.post(`${base}/raw`, rawBody, rawHandler);
    app.post(base, rawBody, eventHandler); // bare /services/collector == /event
  }
  log.info("Splunk HEC receiver mounted at /services/collector[/event|/raw|/health] and /api/hec/*");
}
