/**
 * Universal HTTP collector with a Splunk HEC-compatible surface.
 *
 * Lets any tool that already speaks Splunk's HTTP Event Collector (the Splunk
 * logging drivers, Fluentd/Fluent Bit `splunk_hec` outputs, Vector's
 * `splunk_hec_logs` sink, OTel's Splunk HEC exporter, countless app SDKs) ship
 * to ExSIEM by changing only the URL — no reformatting. And it no longer stops
 * at HEC: ANY body a log source can POST is accepted and run through the
 * parser universe —
 *
 *   · HEC JSON envelopes ({event,...} — single, array, or Splunk's real-world
 *     concatenated-objects stream)
 *   · bare JSON / NDJSON that is NOT a HEC envelope (e.g. a PAN-OS or
 *     Panorama HTTP server profile posting its JSON payload format, or any
 *     appliance webhook) — the object itself is the event
 *   · line-oriented text in any vendor format: PAN-OS CSV (TRAFFIC/THREAT/
 *     CONFIG/GLOBALPROTECT/...), CEF, LEEF, syslog, plain text — straight
 *     from a firewall or Panorama with no forwarder in between
 *
 * Endpoints (Splunk-compatible):
 *   POST /services/collector/event   — JSON HEC events, or any of the above
 *   POST /services/collector         — alias of /event
 *   POST /services/collector/raw     — raw body; each line is one event
 *   GET|POST /services/collector/health[/1.0] — health probe
 *   (also mounted under /api/hec/* so it works behind a prefix-stripping proxy)
 *
 * Auth: `Authorization: Splunk <token>` (Bearer and Basic-password accepted
 * too, plus X-Api-Key and — for devices that cannot set headers — ?token=),
 * where <token> is an ExSIEM API key or agent token — the same credential
 * /api/logs/ingest resolves. Response envelope matches Splunk: {text, code}.
 *
 * #StumpIndustriesLLC;)
 */

import type { Express, Request, Response, NextFunction } from "express";
import express from "express";
import { createHash, randomUUID } from "crypto";
import { storage } from "./storage";
import { createChildLogger } from "./logger";
import { processIngestedLogs, authorizeIngestApiKey, type IngestableLog } from "./routes";
import { classifyBody, eventToLog, extractHecToken, rawLineToLog } from "./hecFormats";
import { cachedIngestLookup } from "./ingestAuthCache";
import { hecAckOutcome, HEC_CODE_SERVER_BUSY, INGEST_BUSY_RETRY_AFTER_SECONDS } from "./lib/ingestAckContract";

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
const hecRawCapture = express.raw({ type: () => true, limit: "20mb" });
// Only POST carries a HEC body. The auth gate lets non-POST through (so the
// health GET works), but the raw capture then buffered a 20 MB PUT/PATCH body
// unauthenticated before it 404'd.
export const hecRawBody = (req: Request, res: Response, next: NextFunction) => {
  if (req.method !== "POST") return next();
  return hecRawCapture(req, res, next);
};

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

// Splunk HEC response codes we emit (subset of the documented set). `success`
// and the retryable `serverBusy` are built by lib/ingestAckContract.ts, which
// decides between them from what the pipeline actually held.
const HEC = {
  success: { text: "Success", code: 0 },
  noData: { text: "No data", code: 5 },
  invalidToken: { text: "Invalid token", code: 4 },
  tokenRequired: { text: "Token is required", code: 2 },
  invalidData: { text: "Invalid data format", code: 6 },
  serverBusy: { text: "Server is busy", code: HEC_CODE_SERVER_BUSY },
};

/** Resolve the presented HEC token to a tenant, mirroring /api/logs/ingest.
 *  Accepts Splunk/Bearer/Basic Authorization, X-Api-Key, and ?token= — a
 *  PAN-OS HTTP server profile can set headers, but plenty of appliances can
 *  only append a query parameter. */
/**
 * Mounted in index.ts AHEAD of hecRawBody: resolves the token from headers or
 * ?token= (never the body) and answers 401 before a single body byte is
 * buffered. Health probes pass through. The handlers below reuse the verdict.
 */
export async function hecAuthBeforeBody(req: Request, res: Response, next: NextFunction): Promise<void> {
  if (req.method !== "POST" || /\/health(\/1\.0)?$/.test(req.path)) return next();
  try {
    const auth = await resolveHecTenant(req);
    if ("status" in auth) {
      if (auth.retryAfterSeconds) res.set("Retry-After", String(auth.retryAfterSeconds));
      res.status(auth.status).json(auth.body); return;
    }
    (req as any).__hecTenant = auth;
    next();
  } catch (err: any) {
    log.error(`HEC auth error: ${err?.message ?? String(err)}`);
    res.status(503).json({ text: "Internal error", code: 8 });
  }
}

export async function resolveHecTenant(req: Request): Promise<{ tenantId: string } | { status: number; body: any; retryAfterSeconds?: number }> {
  const pre = (req as any).__hecTenant;
  if (pre && typeof pre.tenantId === "string") return pre;
  const token = extractHecToken(req.headers as any, req.query as any);
  if (!token) return { status: 401, body: HEC.tokenRequired };

  const hash = createHash("sha256").update(token).digest("hex");

  // Try an ExSIEM API key first (the recommended HEC token), then an agent
  // token. Both lookups ride the ingest auth cache — a Panorama HTTP server
  // profile sends ONE event per request, so an uncached SELECT per request is
  // the dominant cost of that pattern. Policy (active/expiry/IP/scope/rate)
  // still runs per-request inside authorizeIngestApiKey.
  // A credential store that could not be READ says nothing about the token
  // (audit 110 ING-15). Both lookups used to swallow their error and fall
  // through to 401 "Invalid token" — the one answer that tells a Splunk sender
  // its credential is bad, so it stops (or pages someone to rotate a token
  // that is fine) instead of retrying a transient outage. When a lookup fails
  // and the other did not authenticate the token, the answer is the retryable
  // 503 / code 9 "Server is busy" with Retry-After — the same split
  // resolveIngestAuth makes for OTLP and the generic route.
  let lookupFailed = false;
  try {
    const key = await cachedIngestLookup("apiKey", hash, () => (storage as any).getApiKeyByHash?.(hash));
    if (key) {
      const verdict = authorizeIngestApiKey(key, req);
      if ("status" in verdict) return { status: verdict.status, body: { text: verdict.message, code: 4 } };
      return { tenantId: verdict.tenantId };
    }
  } catch { lookupFailed = true; }

  try {
    const agentCfg = await cachedIngestLookup("agentToken", hash, () => storage.getAgentByTokenHash?.(hash));
    if (agentCfg?.tenantId) return { tenantId: agentCfg.tenantId };
  } catch { lookupFailed = true; }

  if (lookupFailed) {
    return { status: 503, retryAfterSeconds: INGEST_BUSY_RETRY_AFTER_SECONDS, body: { text: "Server is busy: token store unavailable", code: HEC_CODE_SERVER_BUSY } };
  }
  return { status: 401, body: HEC.invalidToken };
}

const MAX_EVENTS_PER_REQUEST = 10_000;

export function registerHecRoutes(app: Express): void {
  // Defense in depth: also attach the raw capture at the route level. In
  // production index.ts mounts `hecRawBody` on HEC_PATH_PREFIXES ahead of the
  // global parsers (the only placement that actually works — see hecRawBody);
  // this second mount is a no-op there (body-parser skips an already-parsed
  // body) but keeps the router self-contained if it is ever mounted standalone.
  const rawBody = hecRawBody;

  /** Shared tail: cap, pipeline, Splunk response envelope. */
  const ingest = async (res: Response, tenantId: string, logs: IngestableLog[], had: number) => {
    if (logs.length === 0) return res.status(400).json(had > 0 ? HEC.invalidData : HEC.noData);
    if (logs.length > MAX_EVENTS_PER_REQUEST) {
      return res.status(413).json({ text: `Too many events (${logs.length}); cap is ${MAX_EVENTS_PER_REQUEST}`, code: 6 });
    }
    const result = await processIngestedLogs(logs, tenantId, randomUUID(), "splunk_hec");
    // HEC's envelope has no per-event accounting, so the batch gets ONE verdict
    // — and it used to be `{code: 0}` at HTTP 200 whatever the pipeline did with
    // the events (audit M-02). A Splunk sender reads that as "indexed" and
    // advances; the writer having shed every event was visible only on a metric
    // the sender never sees. The common durability contract now decides:
    // backpressure loss is Splunk's own `code 9 / server is busy` at 503 with
    // Retry-After — what a real indexer answers when its queues block, and what
    // every HEC client already retries — while a policy drop (noise filter) is
    // still a success, because re-sending judged noise is not a fix.
    const outcome = hecAckOutcome(result);
    if (outcome.retryAfterSeconds) res.set("Retry-After", String(outcome.retryAfterSeconds));
    if (outcome.status !== 200) {
      log.warn(
        `HEC batch refused for tenant ${tenantId}: ${result.backpressureDropped} of ${result.total} event(s) not retained ` +
        `(accepted ${result.accepted}, policy-dropped ${result.policyDropped}) — answering ${outcome.status} code ${outcome.body.code}`,
      );
    }
    return res.status(outcome.status).json(outcome.body);
  };

  const eventHandler = async (req: Request, res: Response) => {
    try {
      const auth = await resolveHecTenant(req);
      if ("status" in auth) {
        if (auth.retryAfterSeconds) res.set("Retry-After", String(auth.retryAfterSeconds));
        return res.status(auth.status).json(auth.body);
      }

      const raw = rawBodyText(req);
      if (!raw.trim()) return res.status(400).json(HEC.noData);

      // JSON bodies (HEC envelopes AND bare objects) take the JSON lane; every
      // other body — PAN-OS CSV, syslog, CEF/LEEF, plain text — is ingested
      // line-per-event exactly like /raw, so a Panorama HTTP server profile
      // pointed at ANY collector path just works.
      const cls = classifyBody(raw);
      // Enforce the per-request event cap BEFORE mapping. Mapping every line of a
      // 20 MB body into a full log object and only then discovering there were
      // ten million of them cost ~10 s of synchronous main-thread work and a few
      // hundred MB of garbage per request — paid in full by any valid-token
      // sender before the 413 was ever written. Count first, map second.
      const had = cls.kind === "json" ? cls.events.length : cls.lines.length;
      if (had > MAX_EVENTS_PER_REQUEST) {
        return res.status(413).json({ text: `Too many events (${had}); cap is ${MAX_EVENTS_PER_REQUEST}`, code: 6 });
      }
      const logs: IngestableLog[] = cls.kind === "json"
        ? cls.events.map((ev) => eventToLog(ev, req.ip)).filter((l): l is NonNullable<typeof l> => l != null) as IngestableLog[]
        : cls.lines.map((line) => rawLineToLog(line, req.query as any, req.ip)) as IngestableLog[];
      return await ingest(res, auth.tenantId, logs, had);
    } catch (err: any) {
      log.error(`HEC /event error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      return res.status(500).json({ text: "Internal error", code: 8 });
    }
  };

  const rawHandler = async (req: Request, res: Response) => {
    try {
      const auth = await resolveHecTenant(req);
      if ("status" in auth) {
        if (auth.retryAfterSeconds) res.set("Retry-After", String(auth.retryAfterSeconds));
        return res.status(auth.status).json(auth.body);
      }

      const body = rawBodyText(req);
      // /raw metadata comes from query params (Splunk convention); each
      // non-empty line is one event, format sniffed per line when the sender
      // did not declare a sourcetype.
      const lines = body.split(/\r?\n/).filter((l: string) => l.trim());
      // Same count-before-map ordering as /event (see there).
      if (lines.length > MAX_EVENTS_PER_REQUEST) {
        return res.status(413).json({ text: `Too many events (${lines.length}); cap is ${MAX_EVENTS_PER_REQUEST}`, code: 6 });
      }
      const logs: IngestableLog[] = lines.map((line: string) => rawLineToLog(line, req.query as any, req.ip)) as IngestableLog[];
      return await ingest(res, auth.tenantId, logs, lines.length);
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
  log.info("Universal HTTP/HEC receiver mounted at /services/collector[/event|/raw|/health] and /api/hec/*");
}
